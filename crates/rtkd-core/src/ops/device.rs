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
        (OperationId::Enroll, Request::Enroll(input)) => {
            if input.new_device
                || input
                    .principal
                    .is_some_and(|principal| principal != endpoint.principal())
                || input
                    .org
                    .is_some_and(|org| org != identity.credential.statement.org)
            {
                return crate::api::reported(
                    operation,
                    Outcome::PolicyDenied,
                    None,
                    Some("device admission ceremony channel"),
                );
            }
            endpoint.set_display_name(input.display_name)?;
            let proposal = endpoint
                .endpoint()
                .prepare_recovery_handoff()
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::EnrollmentResult {
                    proposal,
                    device: endpoint.device(),
                    credential: Some(
                        rtk_api::dto::Rce::new(&identity.credential)
                            .map_err(|_| Error::malformed("principal credential"))?,
                    ),
                },
            )
        }
        (OperationId::Recover, Request::Recover(_)) => {
            unavailable(operation, "recovery ceremony channel")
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
