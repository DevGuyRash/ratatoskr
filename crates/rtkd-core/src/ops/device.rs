use super::*;
use rtk_sdk::identity_ops::IdentityDecision;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("device operation mismatch"));
    }
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    match (operation, request) {
        (OperationId::DeviceList, Request::DeviceList(input)) => {
            let devices = endpoint
                .identity_devices(input.principal)
                .await
                .map_err(domain)?;
            let items = devices
                .iter()
                .map(|certificate| {
                    Ok(rtk_api::dto::DeviceView {
                        certificate: rtk_api::dto::Rce::new(certificate)
                            .map_err(|_| Error::malformed("device certificate"))?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            crate::api::completed(
                operation,
                super::thread::page(
                    items,
                    &rtk_api::dto::PageRequest {
                        space: None,
                        cursor: input.cursor,
                        limit: input.limit,
                    },
                )?,
            )
        }
        (OperationId::DeviceGet, Request::DeviceGet(input)) => {
            let certificate = endpoint
                .identity_certificate(input.device)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::DeviceView {
                    certificate: rtk_api::dto::Rce::new(&certificate)
                        .map_err(|_| Error::malformed("device certificate"))?,
                },
            )
        }
        (OperationId::Enroll, Request::Enroll(input)) => {
            let identity = endpoint.identity().await.map_err(domain)?;
            if input.new_device
                || input.principal.is_some_and(|p| p != runtime.principal())
                || input
                    .org
                    .is_some_and(|o| o != identity.credential.statement.org)
            {
                return prepare(
                    operation,
                    endpoint,
                    IdentityDecision::Enroll {
                        principal: input.principal,
                        org: input.org,
                        new_device: input.new_device,
                    },
                )
                .await;
            }
            runtime.set_display_name(input.display_name)?;
            let proposal = endpoint.prepare_recovery_handoff().await.map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::EnrollmentResult {
                    proposal,
                    device: runtime.device(),
                    credential: Some(
                        rtk_api::dto::Rce::new(&identity.credential)
                            .map_err(|_| Error::malformed("credential"))?,
                    ),
                },
            )
        }
        (OperationId::DeviceRevoke, Request::DeviceRevoke(input)) => {
            prepare(
                operation,
                endpoint,
                IdentityDecision::RevokeDevice {
                    device: input.device,
                },
            )
            .await
        }
        (OperationId::DeviceRotate, Request::DeviceRotate(input)) => {
            prepare(
                operation,
                endpoint,
                IdentityDecision::RotateDevice {
                    device: input.device,
                },
            )
            .await
        }
        (OperationId::Recover, Request::Recover(input)) => {
            prepare(
                operation,
                endpoint,
                IdentityDecision::Recover {
                    principal: input.principal,
                    lost_devices: input.lost_devices,
                },
            )
            .await
        }
        _ => Err(Error::malformed("device operation mismatch")),
    }
}

pub(super) async fn prepare(
    operation: OperationId,
    endpoint: &rtk_sdk::Endpoint,
    decision: IdentityDecision,
) -> Result<Value> {
    let proposal = endpoint
        .prepare_identity_decision(decision)
        .await
        .map_err(domain)?;
    crate::api::reported(
        operation,
        Outcome::CeremonyRequired,
        Some(proposal),
        Some("PRD §20.1: separated identity confirmation required"),
    )
}
