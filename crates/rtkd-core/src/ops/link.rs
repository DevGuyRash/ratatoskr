use super::*;

/// Link serving is owned by the broker/gateway link service. The minimal `rtkd run` assembly
/// deliberately has no link store or broker session, so link mutations/readers report the
/// optional capability as absent rather than claiming a completed link operation.
fn link_capability_absent(operation: OperationId) -> Result<Value> {
    crate::api::reported(
        operation,
        Outcome::CapabilityAbsent,
        None,
        Some("link service assembly"),
    )
}

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::Locate, Request::Locate(input)) => {
            let locator = endpoint
                .endpoint()
                .create_locator_artifact(input.target)
                .await
                .map_err(domain)?;
            let url = if input.web {
                let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
                config
                    .broker_endpoint()
                    .map(|origin| {
                        let web_origin = origin
                            .strip_prefix("wss://")
                            .map_or_else(|| origin.to_owned(), |host| format!("https://{host}"));
                        let web_origin = web_origin.trim_end_matches('/');
                        rtk_sdk::web_locator(&rtk_sdk::native_locator(&locator), web_origin)
                    })
                    .transpose()
                    .map_err(domain)?
            } else {
                None
            };
            crate::api::completed(
                operation,
                rtk_api::dto::LocateResult {
                    locator: rtk_api::dto::Rce::new(&locator)
                        .map_err(|_| Error::malformed("locator"))?,
                    url,
                },
            )
        }
        (OperationId::LocatorResolve, Request::LocatorResolve(input)) => {
            let locator = input
                .locator
                .decode()
                .map_err(|_| Error::malformed("locator"))?;
            let resolution = endpoint
                .endpoint()
                .resolve_locator_artifact(locator)
                .await
                .map_err(domain)?;
            let message = match resolution {
                rtk_sdk::LocatorResolution::Resolved(message)
                | rtk_sdk::LocatorResolution::Superseded {
                    latest: message, ..
                } => message,
                rtk_sdk::LocatorResolution::Thread { .. }
                | rtk_sdk::LocatorResolution::Space(_) => {
                    return crate::api::reported(
                        operation,
                        Outcome::TargetMismatch,
                        None,
                        Some("locator does not name a message"),
                    );
                }
            };
            let visible = endpoint
                .endpoint()
                .visible_message(message)
                .await
                .map_err(domain)?;
            let text = match &visible.payload {
                rtk_proto::Payload::Text(payload) => Some(payload.text.clone()),
                _ => None,
            };
            let secret = match &visible.payload {
                rtk_proto::Payload::Secret(payload) => Some(
                    rtk_api::dto::Rce::new(&payload.handle)
                        .map_err(|_| Error::malformed("secret handle"))?,
                ),
                _ => None,
            };
            let refs = visible
                .refs
                .iter()
                .map(|locator| {
                    rtk_api::dto::Rce::new(locator).map_err(|_| Error::malformed("message locator"))
                })
                .collect::<Result<Vec<_>>>()?;
            crate::api::completed(
                operation,
                rtk_api::dto::MessageView {
                    message: visible.message,
                    author: visible.author,
                    thread: visible.thread,
                    kind: visible.kind,
                    text,
                    secret,
                    reply_to: visible.reply_to,
                    refs,
                    attachments: visible
                        .attachments
                        .into_iter()
                        .map(|(index, attachment)| rtk_api::dto::AttachmentInfo {
                            index,
                            name: attachment.name,
                            media_type: attachment.media_type,
                            size: attachment.size,
                        })
                        .collect(),
                    at: visible.at,
                },
            )
        }
        (
            OperationId::LinkCreate
            | OperationId::LinkGet
            | OperationId::LinkList
            | OperationId::LinkOpen
            | OperationId::LinkRedeem
            | OperationId::LinkPost
            | OperationId::LinkRevoke
            | OperationId::Paste,
            _,
        ) => link_capability_absent(operation),
        _ => unavailable(operation, "link operation mismatch"),
    }
}
