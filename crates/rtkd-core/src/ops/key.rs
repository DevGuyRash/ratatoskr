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
            let evidence = input
                .evidence
                .decode()
                .map_err(|_| Error::malformed("binding evidence"))?;
            super::device::prepare(
                operation,
                endpoint,
                IdentityDecision::BindKey {
                    statement: Box::new(statement),
                    evidence,
                },
            )
            .await
        }
        (OperationId::KeyRevoke, Request::KeyRevoke(input)) => {
            let proof = input
                .proof
                .decode()
                .map_err(|_| Error::malformed("binding revocation proof"))?;
            super::device::prepare(
                operation,
                endpoint,
                IdentityDecision::RevokeKey {
                    principal: input.principal,
                    key: input.key.into(),
                    proof,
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
            let bindings = if input.principal == runtime.principal()
                && context
                    .state_dir
                    .join("identity-authority/configuration.rce")
                    .try_exists()?
            {
                let (authority, _) =
                    crate::identity_authority::open(&runtime, &context.state_dir).await?;
                authority
                    .key_bindings(input.principal)
                    .await
                    .map_err(domain)?
            } else {
                Vec::new()
            };
            let mut bindings = bindings;
            if input.principal == runtime.principal() {
                // Bindings this principal's identity journal installed (§4.11).
                for binding in endpoint.external_bindings().await.map_err(domain)? {
                    if bindings
                        .iter()
                        .any(|(held, _, _)| &held.key == binding.key())
                    {
                        continue;
                    }
                    bindings.push((
                        rtk_proto::RoleBinding {
                            role: binding.role(),
                            key: binding.key().clone(),
                            validity_start: binding.validity_start(),
                            expiry: binding.expiry(),
                            status_sources: binding.status_sources().to_vec(),
                        },
                        binding.revoked_at().is_some(),
                        binding.status_high_water(),
                    ));
                }
            }
            for material in set.keys() {
                let matching = bindings
                    .iter()
                    .filter(|(binding, _, _)| &binding.key == material)
                    .collect::<Vec<_>>();
                items.push(rtk_api::dto::KeyView {
                    key: material.id().map_err(domain)?.into(),
                    material: rtk_api::dto::Rce::new(material)
                        .map_err(|_| Error::malformed("controller key"))?,
                    bindings: matching
                        .iter()
                        .map(|(binding, _, _)| {
                            rtk_api::dto::Rce::new(binding)
                                .map_err(|_| Error::malformed("role binding"))
                        })
                        .collect::<Result<_>>()?,
                    revoked: matching.iter().any(|(_, revoked, _)| *revoked),
                    external_status_checked_at: matching.iter().filter_map(|(_, _, at)| *at).max(),
                });
            }
            for (binding, revoked, checked_at) in bindings {
                let key = binding.key.id().map_err(domain)?;
                if !items.iter().any(|item| item.key == key.into()) {
                    items.push(rtk_api::dto::KeyView {
                        key: key.into(),
                        material: rtk_api::dto::Rce::new(&binding.key)
                            .map_err(|_| Error::malformed("external key"))?,
                        bindings: vec![
                            rtk_api::dto::Rce::new(&binding)
                                .map_err(|_| Error::malformed("role binding"))?,
                        ],
                        revoked,
                        external_status_checked_at: checked_at,
                    });
                }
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
