//! Local API assembly for PRD §16: authority, installation, grants and execution of WASM
//! extensions. The SDK decides authority and `extension::Extensions` runs the module; this only
//! translates DTOs.
use super::*;
use rtk_api::dto::{self, ExtensionCapability};
use rtk_proto::Audience;
use rtk_sdk::RequestSpec;
use rtk_wasm::{Capability, Grant};
use std::time::Duration;

const BROKER_WAIT: Duration = Duration::from_secs(30);

fn capability(input: &ExtensionCapability) -> Capability {
    match input {
        ExtensionCapability::Metadata => Capability::Metadata,
        ExtensionCapability::Plaintext => Capability::Plaintext,
        ExtensionCapability::Output => Capability::Output,
        ExtensionCapability::Log => Capability::Log,
        ExtensionCapability::State => Capability::State,
        ExtensionCapability::Resources => Capability::Resources,
        ExtensionCapability::Timer => Capability::Timer,
        ExtensionCapability::Network { origin } => Capability::Network {
            origin: origin.clone(),
        },
        ExtensionCapability::SecretUse { handle, use_name } => Capability::SecretUse {
            handle: *handle,
            use_name: use_name.clone(),
        },
    }
}

fn installation(input: crate::extension::Installation) -> dto::ExtensionInstallation {
    let declaration = input.declaration;
    dto::ExtensionInstallation {
        instance: input.instance,
        generation: declaration.generation,
        namespace: input.namespace,
        module_hash: declaration.module_hash.to_vec(),
        plaintext_recipient: declaration.plaintext_recipient,
        destinations: declaration.destinations.into_iter().collect(),
    }
}

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    // A refusal names the static layer that made it, so an operator can tell a missing
    // capability from a bad grant without the reply echoing any guest or request content.
    match run(operation, request, context).await {
        Err(error) => crate::api::reported(operation, error.outcome(), None, error.context()),
        done => done,
    }
}

async fn run(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if operation != request.operation() {
        return Err(Error::malformed("extension operation mismatch"));
    }
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    let extensions = runtime.extensions()?;
    // Stopping one's own extension waits for nobody.
    if let Request::ExtRemove(input) = &request {
        let (instance, open_effects) = extensions
            .remove(
                endpoint,
                runtime.sequencer_for(input.space),
                input.space,
                &input.namespace,
            )
            .await?;
        let warning = (!open_effects.is_empty()).then(|| {
            "Calls of this extension are still open: nobody knows whether they took effect. This device sends nothing more for them. Another device that has the extension installed is not told of the removal and may still finish them. To prevent that, remove it there too.".to_owned()
        });
        return crate::api::completed(
            operation,
            dto::ExtensionRemoval {
                instance,
                open_effects,
                warning,
            },
        );
    }
    match request {
        Request::ExtAuthorize(input) => {
            let client = runtime.sequencer_for(input.space).await?;
            let allowed = extensions.conferrable_rights();
            if input.rights.is_empty()
                || input.rights.len() > 64
                || input.rights.iter().any(|right| !allowed.contains(right))
            {
                return Err(Error::denied("extension rights"));
            }
            client.refresh_authority().await.map_err(domain)?;
            let outbox = endpoint
                .extend_authority(
                    &client,
                    input.space,
                    input.principal,
                    input.rights.into_iter().collect(),
                )
                .await
                .map_err(domain)?;
            client
                .wait_accepted(outbox, BROKER_WAIT)
                .await
                .map_err(domain)?;
            let info = endpoint.space_info(input.space).await.map_err(domain)?;
            crate::api::completed(
                operation,
                dto::Committed {
                    generation: info.policy_generation,
                    seq: info.cursor,
                },
            )
        }
        Request::ExtInstall(input) => {
            let client = runtime.sequencer_for(input.space).await?;
            let installed = extensions
                .install(
                    endpoint,
                    &client,
                    runtime.principal(),
                    input.space,
                    &input.namespace,
                )
                .await?;
            crate::api::completed(operation, installation(installed))
        }
        Request::ExtGrant(input) => {
            let client = runtime.sequencer_for(input.space).await?;
            let name = crate::extension::grant_name(&capability(&input.capability));
            let op = format!("ext:grant:{name}");
            let operation_name = input
                .operation
                .parse()
                .map_err(|_| Error::malformed("extension operation"))?;
            let grant = Grant {
                instance: input.instance,
                generation: input.generation,
                space: input.space,
                principal: input.principal,
                operation: operation_name,
                capability: capability(&input.capability),
                invocation: input.invocation,
                expires_at: input.expires_at,
            };
            let args =
                rtk_codec::to_vec(&grant).map_err(|_| Error::malformed("extension grant"))?;
            let now = endpoint.now();
            if input.expires_at <= now {
                return Err(Error::refused(Outcome::TimedOut, "extension grant expiry"));
            }
            let longest = endpoint
                .security_bounds()
                .await
                .map_err(domain)?
                .longest_token(true);
            let lifetime = input.expires_at.saturating_since(now).min(longest);
            let intent = super::message::intent_digest(
                operation,
                &(input.space, input.thread, &op, &args, input.expires_at),
            )?;
            let (outbox, request_id) = match endpoint
                .request_submission(input.space, input.request, intent)
                .await
                .map_err(domain)?
            {
                Some(previous) => previous,
                None => {
                    let capability_ref = match input.capability_ref {
                        Some(token) => {
                            token.decode().map_err(|_| Error::malformed("capability"))?
                        }
                        None => endpoint
                            .request_capability(input.space, op.clone(), lifetime)
                            .await
                            .map_err(domain)?,
                    };
                    endpoint
                        .request_with_id_idempotent(
                            RequestSpec {
                                space: input.space,
                                thread: input.thread,
                                op,
                                args,
                                capability: capability_ref,
                                deadline: input.expires_at,
                                parent: None,
                                audience: Audience::ThreadSubscribers,
                                wake: rtk_types::WakeLevel::None,
                                wake_targets: Default::default(),
                            },
                            Some(input.request),
                            input.request,
                            intent,
                        )
                        .await
                        .map_err(domain)?
                }
            };
            client
                .wait_accepted(outbox, BROKER_WAIT)
                .await
                .map_err(domain)?;
            let snapshot = endpoint
                .request_snapshot(input.space, request_id)
                .await
                .map_err(domain)?
                .ok_or_else(|| {
                    Error::refused(Outcome::OutcomeUnknown { reason: None }, "grant projection")
                })?;
            let disclosure = match &input.capability {
                ExtensionCapability::Network { .. } => Some("While the outcome is open, the request’s audience (all thread subscribers if the request names nobody) can read the address and content of outgoing calls saved for retry. An extension can send more than the request contained.".to_owned()),
                ExtensionCapability::SecretUse { .. } => Some("The extension decides what this secret is used for within the named use and reads what the use returns. It never sees the secret itself. The grant counts only on your own devices and only while the secret's policy allows the use.".to_owned()),
                _ => None,
            };
            crate::api::completed(
                operation,
                dto::ExtensionGrantView {
                    grant: super::request::view(snapshot),
                    disclosure,
                },
            )
        }
        Request::ExtInvoke(input) => {
            let client = runtime.sequencer_for(input.space).await?;
            let invoked = extensions
                .invoke(
                    &context,
                    endpoint,
                    &client,
                    input.space,
                    input.request,
                    input.grants,
                )
                .await?;
            let module = |p: &rtk_wasm::Provenance| dto::ExtensionProvenance {
                instance: p.instance,
                generation: p.generation,
                namespace: p.namespace.clone(),
                module_hash: p.module_hash.to_vec(),
            };
            crate::api::completed(
                operation,
                dto::ExtensionInvocation {
                    request: input.request,
                    completion: invoked.completion,
                    answer_unavailable: invoked.result.is_none(),
                    value: invoked.result.as_ref().map(|result| result.value),
                    output: invoked
                        .result
                        .iter()
                        .flat_map(|result| &result.output)
                        .map(|item| dto::ExtensionOutput {
                            provenance: module(&item.provenance),
                            trust_floor: dto::ExtensionTrustFloor::External,
                            kind: item.kind.as_ref().map(ToString::to_string),
                            bytes: item.bytes.to_vec(),
                        })
                        .collect(),
                },
            )
        }
        Request::ExtSwap(input) => {
            let client = runtime.sequencer_for(input.space).await?;
            let hash: [u8; 32] = input
                .module_hash
                .as_slice()
                .try_into()
                .map_err(|_| Error::malformed("extension module hash"))?;
            let swapped = extensions
                .swap(
                    endpoint,
                    &client,
                    runtime.principal(),
                    crate::extension::SwapPlan {
                        space: input.space,
                        namespace: input.namespace,
                        module_hash: hash,
                        grants: input.grants,
                    },
                )
                .await?;
            crate::api::completed(
                operation,
                dto::ExtensionSwap {
                    old_generation: swapped.old_generation,
                    generation: swapped.generation,
                    rolled_back: swapped.cause.is_some(),
                    cause: swapped.cause,
                    outstanding_effects: swapped
                        .effects
                        .iter()
                        .map(|attempt| dto::Rce::new(attempt).map_err(domain))
                        .collect::<Result<Vec<_>>>()?,
                },
            )
        }
        _ => Err(Error::malformed("extension operation request")),
    }
}
