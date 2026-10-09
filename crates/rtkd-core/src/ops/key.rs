use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let identity = endpoint.endpoint().identity().await.map_err(domain)?;
    if !matches!(operation, OperationId::KeyList) || !matches!(request, Request::KeyList(_)) {
        return unavailable(operation, "key mutation ceremony channel");
    }
    let Some(set) = identity.credential.statement.controller_set else {
        return crate::api::completed(
            operation,
            rtk_api::dto::Page::<rtk_api::dto::KeyView> {
                items: Vec::new(),
                next_cursor: None,
            },
        );
    };
    let mut items = Vec::new();
    for material in set.keys() {
        let key = material.id().map_err(domain)?;
        items.push(rtk_api::dto::KeyView {
            key: key.into(),
            material: rtk_api::dto::Rce::new(material)
                .map_err(|_| Error::malformed("controller key"))?,
            bindings: Vec::new(),
            revoked: false,
            external_status_checked_at: None,
        });
    }
    crate::api::completed(
        operation,
        rtk_api::dto::Page {
            items,
            next_cursor: None,
        },
    )
}
