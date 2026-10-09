use super::*;
use rtk_policy::SpaceTemplate;
use rtk_sdk::SpaceKind;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::SpaceList, Request::SpaceList(_)) => {
            let mut items = Vec::new();
            for space in endpoint.endpoint().spaces().await.map_err(domain)? {
                items.push(space_view(
                    &endpoint
                        .endpoint()
                        .space_info(space)
                        .await
                        .map_err(domain)?,
                ));
            }
            crate::api::completed(
                operation,
                rtk_api::dto::Page {
                    items,
                    next_cursor: None,
                },
            )
        }
        (OperationId::SpaceGet, Request::SpaceGet(input)) => crate::api::completed(
            operation,
            space_view(
                &endpoint
                    .endpoint()
                    .space_info(input.space)
                    .await
                    .map_err(domain)?,
            ),
        ),
        (OperationId::SpaceCreate, Request::SpaceCreate(input)) => {
            let template = template_for(&endpoint, &input.template)?;
            let space = endpoint
                .endpoint()
                .create_space(template, SpaceKind::Group)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                space_view(
                    &endpoint
                        .endpoint()
                        .space_info(space)
                        .await
                        .map_err(domain)?,
                ),
            )
        }
        (OperationId::TemplateGet, Request::TemplateGet(input)) => {
            let template = template_for(&endpoint, &input.template)?;
            let policy = template.policy.clone();
            crate::api::completed(
                operation,
                rtk_api::dto::TemplateView {
                    id: input.template,
                    description: template.template.id().to_owned(),
                    confidentiality: policy.confidentiality,
                    discoverability: policy.discoverability,
                    required_capabilities: Vec::new(),
                    document: rtk_api::dto::Rce::new(&template)
                        .map_err(|_| Error::malformed("template"))?,
                },
            )
        }
        _ => unavailable(operation, "space operation assembly"),
    }
}

fn template_for(
    endpoint: &EndpointRuntime,
    id: &rtk_types::CapabilityId,
) -> Result<rtk_policy::TemplateDocument> {
    let template = match id.as_str() {
        "template.direct" => SpaceTemplate::Direct,
        "template.solo" => SpaceTemplate::Solo,
        "template.team" => SpaceTemplate::Team,
        "template.swarm" => SpaceTemplate::Swarm,
        "template.incident" => SpaceTemplate::Incident,
        "template.community" => SpaceTemplate::Community,
        "template.forum" => SpaceTemplate::Forum,
        "template.announce" => SpaceTemplate::Announce,
        "template.paste" => SpaceTemplate::Paste,
        _ => return Err(Error::refused(Outcome::NotFound, "space template")),
    };
    endpoint.release_template(template)
}
