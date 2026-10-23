use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("link operation mismatch"));
    }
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
                let origin = match config.broker_endpoint() {
                    Some(origin) => Some(origin.to_owned()),
                    None => endpoint.embedded_broker_origin().await?,
                };
                origin
                    .as_deref()
                    .map(|origin| {
                        let destination = rtk_net::Destination::parse(origin).map_err(domain)?;
                        let origin = destination.origin().as_str();
                        let web_origin = origin
                            .strip_prefix("wss://")
                            .map_or_else(|| origin.to_owned(), |host| format!("https://{host}"));
                        let web_origin = url::Url::parse(&web_origin)
                            .map_err(|_| Error::malformed("locator broker origin"))?
                            .origin()
                            .ascii_serialization();
                        rtk_sdk::web_locator(&rtk_sdk::native_locator(&locator), &web_origin)
                            .map_err(domain)
                    })
                    .transpose()?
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
            let (message, edited) = match resolution {
                rtk_sdk::LocatorResolution::Resolved(message) => (message, None),
                rtk_sdk::LocatorResolution::Superseded { original, latest } => {
                    (latest, Some(original))
                }
                rtk_sdk::LocatorResolution::Thread { space, thread } => {
                    return crate::api::completed(
                        operation,
                        rtk_api::dto::LocatorView::Thread {
                            thread: thread_view(endpoint.endpoint(), space, thread).await?,
                        },
                    );
                }
                rtk_sdk::LocatorResolution::Space(space) => {
                    let info = endpoint
                        .endpoint()
                        .space_info(space)
                        .await
                        .map_err(domain)?;
                    return crate::api::completed(
                        operation,
                        rtk_api::dto::LocatorView::Space {
                            space: super::space_view(&info),
                        },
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
                rtk_api::dto::LocatorView::Message {
                    message: Box::new(rtk_api::dto::MessageView {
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
                    }),
                    edited,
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
        ) => unavailable(
            operation,
            "broker link service is not connected to the local API",
        ),
        _ => unavailable(operation, "link operation mismatch"),
    }
}

/// A located thread as its members see it: the main thread is `main`; another thread's title is
/// shown only while its announcement passes the retention gate, and otherwise it is not visible.
async fn thread_view(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
) -> Result<rtk_api::dto::ThreadView> {
    let info = endpoint.space_info(space).await.map_err(domain)?;
    let title = if thread == info.main_thread {
        "main".to_owned()
    } else {
        endpoint
            .thread_title(space, thread)
            .await
            .map_err(domain)?
            .ok_or_else(|| Error::refused(Outcome::NotVisible, "located thread"))?
    };
    Ok(rtk_api::dto::ThreadView {
        space,
        thread,
        title,
    })
}
