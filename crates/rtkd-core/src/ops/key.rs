use super::*;
use rtk_sdk::identity_ops::IdentityDecision;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("key operation mismatch"));
    }
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    match (operation, request) {
        (OperationId::KeyBind, Request::KeyBind(input)) => {
            let statement = input
                .statement
                .decode()
                .map_err(|_| Error::malformed("controller statement"))?;
            if !matches!(
                statement.statement.body,
                rtk_proto::ControllerStatementBody::RoleBinding(_)
            ) {
                return Err(Error::malformed("key binding statement"));
            }
            super::device::prepare(
                operation,
                endpoint,
                IdentityDecision::BindKey {
                    statement: Box::new(statement),
                },
            )
            .await
        }
        (OperationId::KeyRevoke, Request::KeyRevoke(input)) => {
            super::device::prepare(
                operation,
                endpoint,
                IdentityDecision::RevokeKey {
                    principal: input.principal,
                    key: input.key.into(),
                },
            )
            .await
        }
        (OperationId::KeyList, Request::KeyList(input)) => {
            let set = endpoint
                .principal_controller_set(input.principal)
                .await
                .map_err(domain)?;
            let mut items = Vec::new();
            for material in set.keys() {
                // Native keys have no external binding. Missing KT evidence must not be
                // reported as a live external binding.
                if !matches!(material, rtk_proto::KeyMaterial::Ed25519(_)) {
                    return Err(Error::refused(
                        Outcome::PolicyInputStale,
                        "external role binding",
                    ));
                }
                items.push(rtk_api::dto::KeyView {
                    key: material.id().map_err(domain)?.into(),
                    material: rtk_api::dto::Rce::new(material)
                        .map_err(|_| Error::malformed("controller key"))?,
                    bindings: Vec::new(),
                    revoked: false,
                    external_status_checked_at: None,
                });
            }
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
        _ => Err(Error::malformed("key operation mismatch")),
    }
}
