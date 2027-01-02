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
            if matches!(&statement.statement.body, rtk_proto::ControllerStatementBody::RoleBinding(binding)
                if binding.role == rtk_proto::BindingRole::RecoverySigner && !matches!(binding.key, rtk_proto::KeyMaterial::OpenPgp{..} | rtk_proto::KeyMaterial::ExternalEd25519(_) | rtk_proto::KeyMaterial::CloudKms{..}))
            {
                return Err(Error::denied(
                    "choose OpenPGP or a hardware signing key for the recovery role",
                ));
            }
            if statement.signatures.is_empty() {
                return super::governance::ask_controllers(
                    operation,
                    &runtime,
                    statement.statement,
                )
                .await;
            }
            let evidence = input
                .evidence
                .decode()
                .map_err(|_| Error::malformed("binding evidence"))?;
            let evidence = endpoint
                .with_controller_status(statement.clone(), evidence)
                .await
                .map_err(domain)?;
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
            let (items, _) = views(&context, &runtime, input.principal, None).await?;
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

pub(super) async fn views(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    principal: rtk_types::PrincipalId,
    key: Option<rtk_proto::ControllerKeyId>,
) -> Result<(
    Vec<rtk_api::dto::KeyView>,
    Option<rtk_authority::ExternalStatus>,
)> {
    let endpoint = runtime.endpoint();
    let polling = endpoint
        .security_bounds()
        .await
        .map_err(domain)?
        .external_key_status_polling();
    let remote = if principal == runtime.principal() {
        None
    } else {
        let source = runtime.kt_reader().await.ok();
        Some(
            endpoint
                .proven_kt_entry(principal, source.as_ref())
                .await
                .map_err(domain)?,
        )
    };
    let set = match &remote {
        Some(entry) => entry.controller_set.clone(),
        None => Some(
            endpoint
                .principal_controller_set(principal)
                .await
                .map_err(domain)?,
        ),
    };
    let mut items = Vec::new();
    if let Some(set) = set {
        for material in set.keys() {
            items.push(key_view(material)?);
        }
    }
    if let Some(entry) = remote {
        for attribute in &entry.attributes {
            let rtk_kt::KtAttribute::AttestedKey {
                key,
                purpose,
                monitored,
            } = attribute
            else {
                continue;
            };
            if !matches!(
                key,
                rtk_proto::KeyMaterial::Ssh(_) | rtk_proto::KeyMaterial::OpenPgp { .. }
            ) {
                continue;
            }
            let id = key.id().map_err(domain)?;
            for attr in &entry.attributes {
                let rtk_kt::KtAttribute::ExternalKeyRole(bound) = attr else {
                    continue;
                };
                if bound.key_fingerprint != id.0 || bound.role != purpose.kt_name() {
                    continue;
                }
                let Some(expiry) = bound.expires_at else {
                    continue;
                };
                let binding = rtk_proto::RoleBinding {
                    key: key.clone(),
                    role: *purpose,
                    validity_start: bound.valid_from,
                    expiry,
                    status_sources: Vec::new(),
                };
                add_binding(
                    &mut items,
                    principal,
                    &binding,
                    bound.revoked_at.is_some(),
                    None,
                    *monitored,
                    None,
                )?;
            }
        }
        return Ok((items, None));
    }

    let mut bindings = Vec::new();
    let mut status = None;
    if let Some((_, peer)) = context
        .peers
        .iter()
        .find(|(role, _)| *role == ProcessRole::Authority)
    {
        if let Some(crate::roles::AuthorityResponse::MonitoredKeys {
            bindings: observed,
            status: poll,
        }) = crate::roles::monitored_keys(
            peer,
            endpoint.identity().await.map_err(domain)?.authority,
            principal,
            key,
        )
        .await?
        {
            bindings = observed;
            status = poll.map(|s| *s);
        }
    } else if context
        .state_dir
        .join("identity-authority/configuration.rce")
        .try_exists()?
        && !context.state_dir.join("remote-broker.rce").try_exists()?
    {
        let authority = crate::identity_authority::open(runtime, &context.state_dir).await?;
        bindings = authority.key_bindings(principal).await.map_err(domain)?;
        if let Some(key) = key {
            status = match authority.external_status(principal, key).await {
                Ok(status) => Some(status),
                Err(error)
                    if matches!(error.outcome(), Outcome::NotFound | Outcome::PolicyDenied) =>
                {
                    None
                }
                Err(error) => return Err(domain(error)),
            };
        }
    }

    // The endpoint's journal can already contain a revocation the monitor has not seen.
    for binding in endpoint.external_bindings().await.map_err(domain)? {
        bindings.push(rtk_authority::MonitoredBinding {
            binding: rtk_proto::RoleBinding {
                role: binding.role(),
                key: binding.key().clone(),
                validity_start: binding.validity_start(),
                expiry: binding.expiry(),
                status_sources: binding.status_sources().to_vec(),
            },
            revoked: binding.revoked_at().is_some(),
            forges: Vec::new(),
            passkey: binding.attestation().passkey_kind(),
            checked_at: binding.status_high_water(),
            polling,
        });
    }
    let now = endpoint.now();
    for observed in bindings {
        let stale = !observed.binding.status_sources.is_empty()
            && observed
                .checked_at
                .is_none_or(|at| !at.is_fresh(now, observed.polling));
        let item = add_binding(
            &mut items,
            principal,
            &observed.binding,
            observed.revoked,
            observed.checked_at,
            stale,
            observed.passkey,
        )?;
        item.forge_advisories.extend(
            observed
                .forges
                .iter()
                .map(rtk_authority::ForgeObservation::advisory),
        );
    }
    for (key, statement, evidence) in endpoint.recovery_grants().await.map_err(domain)? {
        if let Some(item) = items
            .iter_mut()
            .find(|item| item.key == rtk_api::dto::ControllerKeyId::from(key))
        {
            item.recovery_binding = Some(rtk_api::dto::KeyBindRequest {
                statement: rtk_api::dto::Rce::new(&statement).map_err(domain)?,
                evidence: rtk_api::dto::Rce::new(&evidence).map_err(domain)?,
            });
        }
    }
    #[cfg(feature = "openpgp")]
    for (key, issuers) in endpoint.certification_claims().await.map_err(domain)? {
        if let Some(item) = items
            .iter_mut()
            .find(|item| item.key == rtk_api::dto::ControllerKeyId::from(key))
        {
            item.certification_statements.extend(issuers.into_iter().map(|fp|format!("Certification attributed to {}. Unverified issuer claim. Admission requires verification against the key named by the space.",data_encoding::HEXUPPER.encode(&fp))));
        }
    }
    Ok((items, status))
}

fn key_view(material: &rtk_proto::KeyMaterial) -> Result<rtk_api::dto::KeyView> {
    Ok(rtk_api::dto::KeyView {
        certification_statements: Vec::new(),
        key: material.id().map_err(domain)?.into(),
        forge_advisories: Vec::new(),
        signer_disclosure: material.signer_disclosure(None),
        fingerprint: match material {
            rtk_proto::KeyMaterial::Ssh(line) => Some(
                rtk_crypto::SshPublicKey::from_openssh(line)
                    .map_err(domain)?
                    .fingerprint(),
            ),
            rtk_proto::KeyMaterial::OpenPgp { fingerprint, .. } => {
                Some(data_encoding::HEXUPPER.encode(fingerprint))
            }
            _ => None,
        },
        material: rtk_api::dto::Rce::new(material).map_err(domain)?,
        bindings: Vec::new(),
        revoked: false,
        external_status_checked_at: None,
        external_status_warning: None,
        recovery_binding: None,
        attestations: Vec::new(),
    })
}

fn add_binding<'a>(
    items: &'a mut Vec<rtk_api::dto::KeyView>,
    principal: rtk_types::PrincipalId,
    binding: &rtk_proto::RoleBinding,
    revoked: bool,
    checked_at: Option<rtk_types::Timestamp>,
    stale: bool,
    passkey: Option<rtk_proto::PasskeyKind>,
) -> Result<&'a mut rtk_api::dto::KeyView> {
    let id = binding.key.id().map_err(domain)?;
    let encoded = rtk_api::dto::Rce::new(binding).map_err(domain)?;
    let item = if let Some(index) = items.iter().position(|item| item.key == id.into()) {
        &mut items[index]
    } else {
        items.push(key_view(&binding.key)?);
        items
            .last_mut()
            .ok_or_else(|| Error::malformed("key list"))?
    };
    if passkey.is_some() || matches!(binding.key, rtk_proto::KeyMaterial::CloudKms { .. }) {
        item.signer_disclosure = binding.key.signer_disclosure(passkey);
    }
    item.revoked |= revoked;
    // The authority's watch precedes the journal copy and knows its configured bound.
    if !item.bindings.contains(&encoded) {
        item.bindings.push(encoded);
        item.attestations.push(rtk_labels::ux::KeyAttestation {
            purpose: binding.role.kt_name().into(),
            valid_from: binding.validity_start,
            expiry: binding.expiry,
            controller_to_key: format!(
                "The controller of {principal} signed that this key belongs to the principal"
            ),
            key_to_principal: format!("This key signed that it belongs to {principal}"),
        });
        item.external_status_checked_at = item.external_status_checked_at.max(checked_at);
        if stale {
            item.external_status_warning = Some(rtk_labels::ux::STALE_KEY_WARNING.into());
        }
    }
    Ok(item)
}
