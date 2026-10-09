use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let identity = endpoint.endpoint().identity().await.map_err(domain)?;
    match (operation, request) {
        (OperationId::DeviceGet, Request::DeviceGet(request))
            if request.device == endpoint.device() =>
        {
            crate::api::completed(
                operation,
                rtk_api::dto::DeviceView {
                    certificate: rtk_api::dto::Rce::new(&identity.certificate)
                        .map_err(|_| Error::malformed("device certificate"))?,
                },
            )
        }
        (OperationId::DeviceList, Request::DeviceList(_)) => crate::api::completed(
            operation,
            rtk_api::dto::Page {
                items: vec![rtk_api::dto::DeviceView {
                    certificate: rtk_api::dto::Rce::new(&identity.certificate)
                        .map_err(|_| Error::malformed("device certificate"))?,
                }],
                next_cursor: None,
            },
        ),
        (OperationId::Enroll, Request::Enroll(_)) | (OperationId::Recover, Request::Recover(_)) => {
            unavailable(operation, "enrollment and recovery ceremony channel")
        }
        _ => unavailable(operation, "device operation mismatch"),
    }
}
