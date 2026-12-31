use super::*;
use rtk_sdk::identity_ops::IdentityDecision;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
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
                .map(|certificate| view(endpoint, certificate))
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
            crate::api::completed(operation, view(endpoint, &certificate)?)
        }
        (OperationId::Enroll, Request::Enroll(input)) => {
            if let Some(link) = input.link {
                return crate::identity::enroll_link(&runtime, &context, link).await;
            }
            let identity = endpoint.identity().await.map_err(domain)?;
            if input.new_device
                || input.principal.is_some_and(|p| p != runtime.principal())
                || input
                    .org
                    .is_some_and(|o| o != identity.credential.statement.org)
            {
                // A device joins another principal only through an out-of-band link from one of
                // that principal's devices.
                return crate::api::reported(
                    operation,
                    Outcome::Malformed,
                    None,
                    Some(
                        "PRD §4.3: a new device enrolls with a link invitation from a device of its principal",
                    ),
                );
            }
            runtime.set_display_name(input.display_name)?;
            let proposal = crate::recovery::prepare_handoff(&runtime).await?;
            let note = crate::recovery::handoff_note(&runtime, proposal.is_some()).await?;
            crate::api::completed(
                operation,
                rtk_api::dto::EnrollmentResult {
                    pending_device_code: None,
                    proposal,
                    device: runtime.device(),
                    credential: Some(
                        rtk_api::dto::Rce::new(&identity.credential)
                            .map_err(|_| Error::malformed("credential"))?,
                    ),
                    invitation: None,
                    offer: None,
                    code: None,
                    approval: None,
                    ticket: None,
                    presentation: None,
                    recovery_code: None,
                    admission: None,
                    handover: None,
                    note,
                },
            )
        }
        (OperationId::DeviceRevoke, Request::DeviceRevoke(input)) => {
            context.require_secret_owner().await?;
            let made = endpoint
                .secrets_made_on(input.device)
                .await
                .map_err(domain)?;
            let left = left_by_removal(&made);
            // Root on an installed service is the person who installed it, and nobody's agent.
            if crate::api::by_administrator() {
                endpoint
                    .removal_decided_by_administrator(input.device)
                    .await
                    .map_err(domain)?;
            } else if endpoint
                .removal_needs_decision(input.device)
                .await
                .map_err(domain)?
            {
                let proposal = endpoint
                    .prepare_identity_decision(IdentityDecision::RemoveDevice {
                        device: input.device,
                    })
                    .await
                    .map_err(domain)?;
                return crate::api::reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(proposal),
                    Some(left.as_deref().unwrap_or(CONFIRM)),
                );
            }
            let (committed, spaces) =
                crate::identity_authority::revoke(&runtime, &context.state_dir, input.device)
                    .await?;
            let follows = (spaces > 0).then(|| {
                format!("The device is removed from your identity and can no longer connect. It is still listed in {spaces} of your spaces, and this daemon goes on taking it out there by itself. Until then `rtk space get` names it under `leaving`.")
            });
            let left: Vec<_> = follows.into_iter().chain(left).collect();
            match left.as_slice() {
                [] => crate::api::completed(operation, committed),
                left => crate::api::done_but(operation, committed, &left.join(" ")),
            }
        }
        (OperationId::DeviceRotate, Request::DeviceRotate(input)) => {
            // Another device's key is refused for whose it is, and not for who decides here.
            if input.device == runtime.device()
                && let Some(refusal) = super::needs_device(operation, &runtime).await?
            {
                return Ok(refusal);
            }
            prepare(
                operation,
                endpoint,
                IdentityDecision::RotateDevice {
                    device: input.device,
                },
            )
            .await
        }
        (OperationId::DeviceAlerts, Request::DeviceAlerts(_)) => {
            use rtk_api::dto::SelfMonitorState;
            let status = endpoint.transparency_status().await.map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::IdentityAlerts {
                    state: match status.state {
                        rtk_sdk::MonitorState::Unchecked => SelfMonitorState::Unchecked,
                        rtk_sdk::MonitorState::Fresh => SelfMonitorState::Fresh,
                        rtk_sdk::MonitorState::Stale => SelfMonitorState::Stale,
                        rtk_sdk::MonitorState::Alert => SelfMonitorState::Alert,
                        rtk_sdk::MonitorState::Contradicted => SelfMonitorState::Contradicted,
                    },
                    at: status.at,
                    alerts: status
                        .alerts
                        .iter()
                        .map(|alert| {
                            Ok(rtk_api::dto::IdentityAlert {
                                id: rtk_sdk::alert_id(alert).map_err(domain)?,
                                device: match alert {
                                    rtk_kt::MonitorAlert::UnexpectedDevice(device) => {
                                        Some(device.device)
                                    }
                                    _ => None,
                                },
                                description: rtk_sdk::describe_alert(alert),
                            })
                        })
                        .chain(
                            status
                                .forks
                                .iter()
                                .filter(|fork| fork.selected.is_none())
                                .map(|fork| {
                                    Ok(rtk_api::dto::IdentityAlert {
                                        id: fork.id().map_err(domain)?,
                                        device: None,
                                        description: fork.description(),
                                    })
                                }),
                        )
                        .collect::<Result<_>>()?,
                },
            )
        }
        (OperationId::DeviceAcceptAlerts, Request::DeviceAcceptAlerts(input)) => {
            let mut raised = Vec::new();
            for alert in endpoint.transparency_status().await.map_err(domain)?.alerts {
                raised.push((rtk_sdk::alert_id(&alert).map_err(domain)?, alert));
            }
            let alerts = input
                .alerts
                .iter()
                .map(|named| {
                    raised
                        .iter()
                        .find(|(id, _)| id == named)
                        .map(|(_, alert)| alert.clone())
                        .ok_or_else(|| Error::refused(Outcome::NotFound, "identity alert"))
                })
                .collect::<Result<Vec<_>>>()?;
            if let Some(refusal) = super::needs_device(operation, &runtime).await? {
                return Ok(refusal);
            }
            prepare(
                operation,
                endpoint,
                IdentityDecision::AcceptAlerts { alerts },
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

fn view(
    endpoint: &rtk_sdk::Endpoint,
    certificate: &rtk_proto::Signed<rtk_proto::DeviceCertificate>,
) -> Result<rtk_api::dto::DeviceView> {
    let device = certificate.statement.device;
    Ok(rtk_api::dto::DeviceView {
        device,
        this_device: device == endpoint.device(),
        certificate: rtk_api::dto::Rce::new(certificate)
            .map_err(|_| Error::malformed("device certificate"))?,
    })
}

/// What a person has to know when they remove a device that `made` secrets others hold (§7.11). The
/// removal ends them, and nothing that device says can show that a server passed it on.
fn left_by_removal(made: &[rtk_sdk::SecretGift]) -> Option<String> {
    let until = made.iter().map(|gift| gift.expires).max()?;
    let handles: Vec<_> = made.iter().map(|gift| gift.handle.to_string()).collect();
    Some(format!(
        "Removing this device ends the secrets it made and shared: {}. A server that hides the removal could let others go on using them until {}. To be certain, change these credentials at the services that issued them.",
        handles.join(", "),
        until.rfc3339()
    ))
}

const CONFIRM: &str = "PRD §20.1: separated identity confirmation required";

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
        Some(CONFIRM),
    )
}
