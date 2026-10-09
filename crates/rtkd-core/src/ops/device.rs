use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("device operation mismatch"));
    }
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
        (OperationId::DeviceList, Request::DeviceList(request)) => {
            if request.principal != identity.certificate.statement.principal {
                return unavailable(operation, "device-set service assembly");
            }
            let offset = principal_page_offset(&request)?;
            let item = rtk_api::dto::DeviceView {
                certificate: rtk_api::dto::Rce::new(&identity.certificate)
                    .map_err(|_| Error::malformed("device certificate"))?,
            };
            let items = (offset == 0).then_some(item).into_iter().collect();
            crate::api::completed(
                operation,
                rtk_api::dto::Page {
                    items,
                    next_cursor: None,
                },
            )
        }
        (OperationId::DeviceGet, Request::DeviceGet(_)) => {
            unavailable(operation, "device-set service assembly")
        }
        (OperationId::Enroll, Request::Enroll(_)) | (OperationId::Recover, Request::Recover(_)) => {
            unavailable(operation, "enrollment and recovery ceremony channel")
        }
        (OperationId::DeviceRevoke, Request::DeviceRevoke(_))
        | (OperationId::DeviceRotate, Request::DeviceRotate(_)) => {
            unavailable(operation, "device admission ceremony channel")
        }
        _ => Err(Error::malformed("device operation mismatch")),
    }
}

fn principal_page_offset(request: &rtk_api::dto::PrincipalPageRequest) -> Result<usize> {
    if !(1..=rtk_api::dto::MAX_PAGE_ITEMS).contains(&request.limit) {
        return Err(Error::malformed("page limit"));
    }
    match request.cursor.as_deref() {
        None => Ok(0),
        Some(cursor) if !cursor.is_empty() && cursor.bytes().all(|byte| byte.is_ascii_digit()) => {
            cursor.parse().map_err(|_| Error::malformed("page cursor"))
        }
        Some(_) => Err(Error::malformed("page cursor")),
    }
}
