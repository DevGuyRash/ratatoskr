use super::*;
use rtk_policy::SpaceTemplate;
use rtk_sdk::SpaceKind;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("space operation mismatch"));
    }
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::SpaceList, Request::SpaceList(input)) => {
            let mut items = Vec::new();
            for space in endpoint.endpoint().spaces().await.map_err(domain)? {
                if input.space.is_some_and(|selected| selected != space) {
                    continue;
                }
                items.push(view(
                    &endpoint
                        .endpoint()
                        .space_info(space)
                        .await
                        .map_err(domain)?,
                ));
            }
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::SpaceGet, Request::SpaceGet(input)) => crate::api::completed(
            operation,
            view(
                &endpoint
                    .endpoint()
                    .space_info(input.space)
                    .await
                    .map_err(domain)?,
            ),
        ),
        (OperationId::SpaceCreate, Request::SpaceCreate(input)) => {
            create(operation, input, &endpoint, &context).await
        }
        (OperationId::TemplateApply, Request::TemplateApply(input)) => {
            create(operation, input.create, &endpoint, &context).await
        }
        (OperationId::TemplateList, Request::TemplateList(input)) => {
            let templates = [
                SpaceTemplate::Direct,
                SpaceTemplate::Solo,
                SpaceTemplate::Team,
                SpaceTemplate::Swarm,
                SpaceTemplate::Incident,
                SpaceTemplate::Community,
                SpaceTemplate::Forum,
                SpaceTemplate::Announce,
                SpaceTemplate::Paste,
            ];
            let items = templates
                .into_iter()
                .map(|template| {
                    let document = endpoint.release_template(template)?;
                    template_view(&document)
                })
                .collect::<Result<Vec<_>>>()?;
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::TemplateGet, Request::TemplateGet(input)) => {
            let template = template_for(&endpoint, &input.template)?;
            crate::api::completed(operation, template_view(&template)?)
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

fn template_view(template: &rtk_policy::TemplateDocument) -> Result<rtk_api::dto::TemplateView> {
    Ok(rtk_api::dto::TemplateView {
        id: template
            .template
            .id()
            .parse()
            .map_err(|_| Error::malformed("template id"))?,
        description: template.template.id().to_owned(),
        confidentiality: template.policy.confidentiality,
        discoverability: template.policy.discoverability,
        required_capabilities: if template.template == SpaceTemplate::Direct {
            vec![
                "space.direct"
                    .parse()
                    .map_err(|_| Error::malformed("direct capability"))?,
            ]
        } else {
            Vec::new()
        },
        document: rtk_api::dto::Rce::new(template).map_err(|_| Error::malformed("template"))?,
    })
}

async fn create(
    operation: OperationId,
    input: rtk_api::dto::SpaceCreateRequest,
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
) -> Result<Value> {
    let template = template_for(endpoint, &input.template)?;
    // The existing SDK constructor takes only a signed template and a membership kind.
    // Reject intent it cannot represent before creating anything; never sign edited policies
    // with the release key or return a view that invents persisted names or requirements.
    let history = if template.policy.history_none {
        rtk_api::dto::HistoryPolicy::None
    } else {
        rtk_api::dto::HistoryPolicy::ReShare
    };
    if input.name != template.template.id()
        || input.confidentiality != template.policy.confidentiality
        || input.discoverability != template.policy.discoverability
        || input
            .policy
            .as_ref()
            .is_some_and(|policy| policy != &template.policy)
        || !input.required_capabilities.is_empty()
        || input.retention.is_some()
        || input.profile != rtk_api::dto::CryptoProfile::Standard
        || input.history_policy != history
        || !input.archive_custodians.is_empty()
        || input.witnesses.is_some()
        || input.kt_max_staleness.is_some()
    {
        return unavailable(operation, "SDK space creation options are not assembled");
    }
    let kind = match template.template {
        SpaceTemplate::Solo => SpaceKind::Solo,
        SpaceTemplate::Direct => return Err(Error::malformed("direct template requires dm")),
        _ => SpaceKind::Group,
    };
    let space = endpoint
        .endpoint()
        .create_space(template, kind)
        .await
        .map_err(domain)?;
    endpoint.publish_space(space).await?;
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    crate::api::completed(
        operation,
        view(
            &endpoint
                .endpoint()
                .space_info(space)
                .await
                .map_err(domain)?,
        ),
    )
}

fn view(info: &rtk_sdk::SpaceInfo) -> rtk_api::dto::SpaceView {
    let mut view = super::space_view(info);
    view.required_capabilities = info.required_capabilities.clone();
    view
}
