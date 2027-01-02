use super::*;
use crate::secret_state::Activation;
use rtk_api::dto::SecretInputSource;
use rtk_crypto::OsRng;
use rtk_custodian::protocol::{CreatorContext, ValueSource};
use rtk_proto::{CustodianRecipient, IngestOrigin, IngestRequest};
use rtk_secrets::{
    SliceId,
    budget::{BudgetMode, BudgetPolicy, Rate, SliceGrant},
    custody::CapabilityEvidence,
    ledger::Charge,
    policy::{
        Acknowledgments, ContainedForm, Destination, ParameterRule, Recipient, Reveal, UseClause,
        UseForm, UsePolicy,
    },
};
use rtk_types::{EffectClass, Generation, LineageId, MraClass, SecretHandleId, UseClass};
use std::{collections::BTreeMap, io::Write, path::Path};

mod creation;
pub(crate) mod recipients;
pub(crate) mod relay;
pub(crate) use creation::finish_exchange;
pub(crate) use creation::origin as creation_origin;
pub use creation::{Creation, CreationDecision, activation_decision};

pub(crate) fn require_native(endpoint: &crate::endpoint::EndpointRuntime) -> Result<()> {
    if matches!(endpoint.enrolls_as(), crate::endpoint::EnrollAs::Bridge(_)) {
        return Err(Error::refused(
            Outcome::UnsupportedForRecipient,
            "bridges cannot share or reveal secrets",
        ));
    }
    Ok(())
}

/// Dispatch the secret family through the endpoint/custodian boundary.
///
/// Import preparation exchanges metadata only. The CLI uploads the value directly to the
/// custodian child, whose independent activation ceremony remains mandatory. A completed plan
/// is not an activated secret or permission to use it.
pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if matches!(
        &request,
        Request::SecretRelay(_) | Request::SecretForward(_) | Request::SecretReveal(_)
    ) {
        require_native(context.endpoint()?.as_ref())?;
    }
    match request {
        Request::SecretGet(request) => {
            if operation != OperationId::SecretGet {
                return Err(Error::malformed("secret operation mismatch"));
            }
            explain(operation, request.handle, context).await
        }
        Request::SecretPut(input) => {
            if input.rotates.is_some() {
                context.require_secret_owner().await?;
            }
            let endpoint = context.endpoint()?;
            match prepare_put(input, endpoint, context).await {
                Ok(value) => Ok(value),
                Err(error) => {
                    crate::api::reported(operation, error.outcome(), None, error.reason())
                }
            }
        }
        Request::SecretList(input) => {
            let endpoint = context.endpoint()?;
            if let Some(space) = input.space {
                endpoint
                    .endpoint()
                    .space_info(space)
                    .await
                    .map_err(domain)?;
            }
            let peer = peer(&context)?;
            match peer
                .gate(rtk_custodian::protocol::GateCall::Inventory {
                    principal: endpoint.principal(),
                    space: input.space,
                })
                .await?
            {
                rtk_custodian::protocol::GateAnswer::Inventory(handles) => {
                    let mut views = Vec::with_capacity(handles.len());
                    for (handle, generation) in handles {
                        views.push(held_view(&context, &endpoint, handle, generation).await?);
                    }
                    crate::api::completed(operation, super::thread::page(views, &input)?)
                }
                rtk_custodian::protocol::GateAnswer::Refused(outcome) => {
                    crate::api::reported(operation, outcome, None, None)
                }
                _ => Err(Error::malformed("custodian inventory reply")),
            }
        }
        Request::Run(input) => crate::secret_run::run(input, context, None).await,
        Request::SecretUse(input) => use_secret(input, context, None, None).await,
        Request::SecretRetire(input) => {
            use rtk_custodian::protocol::{GateAnswer, GateCall};
            context.require_secret_owner().await?;
            let creator = context.endpoint()?.principal();
            let _write = crate::secret_state::lock(input.handle).await;
            let record = crate::secret_state::load(&context.state_dir, input.handle)?;
            if record.creator.principal != creator
                || record.policy.creator != creator
                || input.generation >= record.policy.generation
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "only the creator can retire a replaced generation",
                ));
            }
            let custodian = peer(&context)?;
            let evidence = match (&input.client_id, input.propagation_seconds) {
                (Some(_), Some(_)) => {
                    return Err(Error::malformed(
                        "name the client or the propagation time, not both",
                    ));
                }
                (Some(_), None) => "issuer-confirmed revocation",
                (None, Some(_)) => {
                    "asked for; the old value is tried until every destination has refused it for that time, and the handle then shows \"probe-evidenced, not issuer-confirmed\""
                }
                (None, None) => "claimed revoked; this report retires nothing",
            };
            match custodian
                .gate(GateCall::RetireReplaced {
                    handle: input.handle,
                    generation: input.generation,
                    creator,
                    client_id: input.client_id,
                    propagation: input
                        .propagation_seconds
                        .map(rtk_types::DurationMs::from_secs),
                    tell: Some(Box::new((record.space, record.policy.clone()))),
                })
                .await?
            {
                GateAnswer::Done => {}
                GateAnswer::Refused(outcome) => {
                    return crate::api::reported(
                        operation,
                        outcome,
                        None,
                        Some(if input.propagation_seconds.is_some() {
                            "The old value is not being tried. Its custodian must still hold it, and each of its destinations needs a read that the custodian can repeat."
                        } else {
                            "No new issuer confirmation. Check the generation and original exchange client ID."
                        }),
                    );
                }
                _ => return Err(Error::malformed("replacement evidence")),
            }
            let GateAnswer::Recovery(summary, _) = custodian
                .gate(GateCall::Recovery {
                    handle: input.handle,
                    generation: record.policy.generation,
                    creator,
                })
                .await?
            else {
                return Err(Error::malformed("replacement summary"));
            };
            crate::api::completed(
                operation,
                rtk_api::dto::ReplacementResult {
                    evidence: evidence.into(),
                    live_values: summary.live,
                },
            )
        }
        Request::SecretRevoke(input) => {
            context.require_secret_owner().await?;
            match revoke(input.handle, context).await {
                Ok(value) => Ok(value),
                Err(error) => {
                    crate::api::reported(operation, error.outcome(), None, error.reason())
                }
            }
        }
        Request::SecretReveal(input) => match reveal(input, context).await {
            Ok(value) => Ok(value),
            Err(error) => crate::api::reported(operation, error.outcome(), None, error.reason()),
        },
        Request::SecretRelay(input) => match relay::relay(input.relay, context).await {
            Ok(value) => Ok(value),
            Err(error) => crate::api::reported(operation, error.outcome(), None, error.reason()),
        },
        Request::SecretBackup(input) => match backup(input, context).await {
            Ok(value) => Ok(value),
            Err(error) => crate::api::reported(operation, error.outcome(), None, error.reason()),
        },
        Request::SecretRestore(input) => match restore(input, context).await {
            Ok(value) => Ok(value),
            Err(error) => crate::api::reported(operation, error.outcome(), None, error.reason()),
        },
        Request::SecretForward(input) => forward(input, context).await,
        // A spend register is written only by the secret's recipient custodians, each reserving
        // the next slot before its own use (§6.13, §7.11 `sequenced`): the custodian signs its
        // reservation for a use that passed every check, and `rtk run` publishes it. A
        // reservation composed by a caller is not a write the register admits.
        Request::SecretReserve(_) => {
            context.endpoint()?;
            crate::api::reported(
                operation,
                Outcome::PolicyDenied,
                None,
                Some("a spend register is written only by recipient custodians before their uses"),
            )
        }
        // §7.11 changes a secret's policy only by rotation (a new generation with a new value)
        // or by a relay's narrowing; uses are added by a rotation that carries the count (`add`). The
        // controller statements that concern a secret are its
        // reveal (§12.9). No in-place controller policy edit is built.
        Request::SecretPolicy(_) => {
            context.endpoint()?;
            crate::api::reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some(
                    "a secret's policy changes by rotation, which can add uses to a count it carries, or by a relay's narrowing",
                ),
            )
        }
        _ => Err(Error::malformed("secret operation mismatch")),
    }
}

/// One bound use, for the caller itself or for its local delegate `behalf` (§12.5).
pub(crate) async fn use_secret(
    input: rtk_api::dto::SecretUseRequest,
    context: Arc<DispatchContext>,
    behalf: Option<Arc<crate::delegates::Live>>,
    extension: Option<(rtk_proto::ExtensionOrigin, rtk_sdk::VerifiedRequest)>,
) -> Result<Value> {
    #[cfg(feature = "notify")]
    {
        // Its type goes deeper than a crate that builds on this one lets the compiler follow.
        let using: futures::future::BoxFuture<'static, Result<Value>> = Box::pin(
            crate::secret_use::use_secret(input, context, behalf, extension),
        );
        match using.await {
            Ok(value) => Ok(value),
            Err(error) => crate::api::reported(
                OperationId::SecretUse,
                error.outcome(),
                None,
                error.reason(),
            ),
        }
    }
    #[cfg(not(feature = "notify"))]
    {
        let _ = (input, context, behalf, extension);
        crate::api::reported(
            OperationId::SecretUse,
            Outcome::CapabilityAbsent,
            None,
            Some("bound uses through the local API are not built into this daemon"),
        )
    }
}

/// `secret.forward` (§7.11 S1 carry): the carrier, holding `secret:share` under fresh authority
/// where the message is (the library's forwarding enforces it, for every surface), forwards its
/// envelopes and the creator-signed policy unchanged into a space with the final recipient.
/// Neither the endpoint nor any custodian opens anything: the final custodian verifies the
/// creator's policy signature and its own key on acceptance.
async fn forward(
    input: rtk_api::dto::SecretForwardRequest,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let client = endpoint.sequencer().await?;
    client
        .refresh_secret_authority(input.message.space)
        .await
        .map_err(crate::secret_reception::feed_error)?;
    let unsupported = || {
        Error::refused(
            Outcome::UnsupportedForRecipient,
            "the recipient needs a current custodian and support for creator-signed revocation updates",
        )
    };
    let policy = endpoint
        .endpoint()
        .forward_policy(input.message)
        .await
        .map_err(|e| {
            if e.outcome() == Outcome::UnsupportedForRecipient {
                unsupported()
            } else {
                domain(e)
            }
        })?;
    // The source is looked at before the space it goes to.
    client
        .refresh_secret_authority(input.space)
        .await
        .map_err(crate::secret_reception::feed_error)?;
    let [who] = policy.recipients.as_slice() else {
        return Err(unsupported());
    };
    let device = who.device.ok_or_else(unsupported)?;
    let [recipient] = &recipients::custodians(
        &endpoint,
        input.space,
        &[who.principal],
        &BTreeMap::from([(who.principal, device)]),
    )
    .await?[..] else {
        return Err(unsupported());
    };
    recipients::floor(&policy, recipient)?;
    if who.custodian != recipient.custodian_key.into() {
        let source = endpoint.kt_reader().await.ok();
        let signer = endpoint
            .endpoint()
            .custodian_statement_key(
                who.principal,
                rtk_crypto::X25519Public::from_bytes(who.custodian.0),
                source.as_ref(),
            )
            .await
            .map_err(domain)?;
        if signer != recipient.statement_key {
            return Err(unsupported());
        }
    }
    let thread = match input.thread {
        Some(thread) => thread,
        None => {
            endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?
                .main_thread
        }
    };
    let (outbox, confirmed) = endpoint
        .endpoint()
        .forward_sealed_secret(input.message, input.space, thread)
        .await
        .map_err(domain)?;
    endpoint
        .sequencer()
        .await?
        .wait_accepted(outbox, std::time::Duration::from_secs(30))
        .await
        .map_err(domain)?;
    let message = endpoint.endpoint().sent_ref(outbox).await.map_err(domain)?;
    crate::api::completed(
        OperationId::SecretForward,
        rtk_api::dto::SecretForwardResult {
            message,
            note: if confirmed {
                "Handed over. The recipient can use it once their custodian has taken it in, and for as long as the giver's device keeps confirming that it stands and this device passes that on."
            } else {
                "Handed over, but it cannot be used yet. The giver's device was asked to confirm that the secret still stands. The recipient can use it once that confirmation has arrived, which takes seconds while the giver's device and this one are online."
            }
            .to_owned(),
        },
    )
}

/// `secret.backup` (§7.9 "Endpoint backups", §7.11 "Backups"): on the user's opt-in, the
/// custodian seals its keys and the secrets it holds, never a partitioned slice, for the recovery
/// code; only that ciphertext crosses the API. The backup then appears in this device's plaintext
/// declaration, as "secret custody backup", in every space whose secrets it holds.
async fn backup(
    input: rtk_api::dto::SecretBackupRequest,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    // The opt-in is the declaration itself, word for word; the custodian checks it again.
    if input.declaration != rtk_custodian::keys::BACKUP_DECLARATION {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a custody backup needs the opt-in declaration, word for word",
        ));
    }
    let recovery = super::backup::recipient(&endpoint, input.recovery_key).await??;
    // Sealed for the recovery code, a value is out of every later end's reach: only what stands now
    // goes in.
    let rotations = if endpoint.is_installed() {
        endpoint
            .endpoint()
            .identity_facts(endpoint.principal())
            .await
            .map_err(domain)?
            .recovery_changes
            .into_iter()
            .map(|change| change.rotation)
            .collect()
    } else {
        Vec::new()
    };
    let custodian = peer(&context)?;
    let mut endpoints = std::collections::BTreeMap::new();
    let mut standing = rtk_custodian::backup::Standing::new();
    let mut omitted = std::collections::BTreeSet::new();
    let mut omitted_secrets = std::collections::BTreeSet::new();
    let mut bindings = context.agents.bindings().await;
    bindings.push((endpoint, context.state_dir.clone()));
    for (agent, state) in bindings {
        let scoped = context.acting_as(agent.clone(), state);
        let who = agent.principal();
        let mut unreadable = std::collections::BTreeSet::new();
        let current =
            crate::secret_ends::standing_here(&scoped, &agent, custodian, &mut unreadable).await;
        if !unreadable.is_empty() || current.is_err() {
            omitted.insert(who);
            omitted_secrets.extend(unreadable);
        }
        let Ok(current) = current else { continue };
        standing.extend(
            current
                .into_iter()
                .map(|(handle, generation)| (who, handle, generation)),
        );
        endpoints.insert(who, agent);
    }
    let (backup, coverage) = custodian
        .backup(recovery, rotations, input.declaration, standing)
        .await?;
    omitted.extend(coverage.omitted);
    omitted_secrets.extend(coverage.omitted_secrets);
    // Each endpoint journals and declares its own backup before the ciphertext leaves.
    // Two agents in the same space have distinct disclosure ledgers.
    let spaces: std::collections::BTreeSet<_> = coverage
        .included
        .iter()
        .map(|&(who, _, space)| (who, space))
        .collect();
    let digest = rtk_crypto::sha256(&rtk_codec::to_vec(&backup).map_err(domain)?);
    let mut included = std::collections::BTreeSet::new();
    for (who, space) in spaces {
        let agent = endpoints
            .get(&who)
            .ok_or_else(|| Error::malformed("custody backup principal"))?;
        disclose_backup(agent, space, digest).await?;
        super::backup::declare(agent, space, true, false).await?;
        included.insert(who);
    }
    crate::api::completed(
        OperationId::SecretBackup,
        rtk_api::dto::SecretBackupView {
            backup: rtk_api::dto::Rce::new(&backup)
                .map_err(|_| Error::malformed("custody backup"))?,
            secrets: coverage
                .included
                .into_iter()
                .map(|(_, handle, _)| handle)
                .collect(),
            included_principals: included.into_iter().collect(),
            omitted_principals: omitted.into_iter().collect(),
            omitted_secrets: omitted_secrets.into_iter().collect(),
        },
    )
}

/// Journal a custody backup in `space`'s disclosure ledger (§7.10 "a backup the user opted
/// into"), as the endpoint's own backup is: an effect whose permit writes the disclosure before
/// it runs. Its call hands nothing anywhere; the caller receives the backup only after every
/// space has recorded it.
async fn disclose_backup(
    endpoint: &crate::endpoint::EndpointRuntime,
    space: rtk_types::SpaceId,
    backup: [u8; 32],
) -> Result<()> {
    use rtk_sdk::{
        CallResult, EffectOutcome, EffectPermit, EffectRunner, ExternalDeclaration,
        ExternalResponse, ExternalSystem, LookupAnswer, RequestSpec,
    };
    struct Disclosed {
        args: Vec<u8>,
    }
    impl ExternalSystem for Disclosed {
        fn declaration(&self) -> ExternalDeclaration {
            ExternalDeclaration {
                durable_external_keys: true,
                external_lookup: true,
                external_retention: rtk_types::DurationMs::from_days(3650),
                duplicate_tolerant: true,
            }
        }
        fn target(&self) -> &str {
            rtk_custodian::keys::BACKUP_DECLARATION
        }
        fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
            Some(rtk_sdk::Disclosure {
                object: rtk_proto::DisclosedObject::Space,
                path: rtk_proto::DisclosurePath::Backup,
                recipient_class: rtk_proto::RecipientClass::NamedSink,
                host_operated: false,
                expiry: None,
            })
        }
        async fn call(&self, _: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
            if op == rtk_sdk::BACKUP_OPERATION && args == self.args {
                CallResult::Done(ExternalResponse {
                    status: None,
                    body: Vec::new(),
                })
            } else {
                CallResult::NotSent
            }
        }
        async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
            LookupAnswer::NotFound
        }
    }
    let sdk = endpoint.endpoint();
    let client = endpoint.sequencer().await?;
    let thread = sdk.space_info(space).await.map_err(domain)?.main_thread;
    let deadline = sdk
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(1));
    let capability = sdk
        .request_capability(
            space,
            rtk_sdk::BACKUP_OPERATION.into(),
            deadline.saturating_since(sdk.now()),
        )
        .await
        .map_err(|error| Error::refused(error.outcome(), "custody backup capability"))?;
    // The journal binds the backup by its digest, never its contents.
    let args =
        rtk_codec::to_vec(&(rtk_custodian::keys::BACKUP_DECLARATION, backup)).map_err(domain)?;
    let id = rtk_types::RequestId::from_bytes(random());
    let (outbox, _) = sdk
        .request_with_id(
            RequestSpec {
                space,
                thread,
                op: rtk_sdk::BACKUP_OPERATION.into(),
                args: args.clone(),
                capability,
                deadline,
                parent: None,
                audience: rtk_proto::Audience::Principals([endpoint.principal()].into()),
                wake: rtk_types::WakeLevel::None,
                wake_targets: Default::default(),
            },
            id,
        )
        .await
        .map_err(|error| Error::refused(error.outcome(), "custody backup request"))?;
    client
        .wait_accepted(outbox, std::time::Duration::from_secs(30))
        .await
        .map_err(|error| Error::refused(error.outcome(), "custody backup acceptance"))?;
    let runner = EffectRunner::new(sdk.clone());
    runner
        .claim(&client, space, id, Generation(1))
        .await
        .map_err(|error| Error::refused(error.outcome(), "custody backup claim"))?;
    match Box::pin(runner.run(&client, space, id, &Disclosed { args }))
        .await
        .map_err(|error| match error.outcome() {
            // The journaled backup is dispatched like any operation: the user's consent decides.
            outcome @ Outcome::DeclinedByRecipientPolicy => Error::refused(
                outcome,
                "a custody backup is journaled as rtk.sdk.backup; add it to your consent policy's operation allow-list",
            ),
            outcome => Error::refused(outcome, "custody backup disclosure"),
        })?
    {
        EffectOutcome::Done { .. } | EffectOutcome::DoneWithoutAnswer { .. } => Ok(()),
        EffectOutcome::OutcomeUnknown { reason } => Err(Error::refused(
            Outcome::OutcomeUnknown { reason },
            "whether the custody backup's disclosure was recorded must be reconciled",
        )),
        _ => Err(Error::refused(
            Outcome::Failed,
            "the custody backup's disclosure was not recorded",
        )),
    }
}

/// `secret.restore` (§7.9, §7.11 "Backups"): the sealed backup goes to the custodian, and the
/// CLI then streams the backup's own key straight to the custodian through the returned handoff,
/// never through the endpoint. Only a custodian that holds no secret is restored.
async fn restore(
    input: rtk_api::dto::SecretRestoreRequest,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    peer(&context)?.replaces_custody()?;
    let backup = input
        .backup
        .decode()
        .map_err(|_| Error::malformed("custody backup"))?;
    let connection = peer(&context)?.http_creator(endpoint.principal()).await?;
    let plan = stage_restore(&connection, &backup).await?;
    crate::api::completed(
        OperationId::SecretRestore,
        handoff(&connection, plan.request, None)?,
    )
}

/// The handoff the CLI streams a value or a backup's key through, straight to the custodian:
/// its socket and request, with the creator channel's token beside the socket, readable only
/// by this user. A system install's custodian, in whose directory the socket is, put it there.
fn handoff(
    connection: &crate::custody::CreatorConnection,
    request: rtk_types::RequestId,
    proposal: Option<rtk_types::ProposalId>,
) -> Result<rtk_api::dto::SecretIngestPlan> {
    if connection.hands_off() {
        let mut token_file =
            rtk_crypto::private_fs::create(connection.socket().with_extension("token"))?;
        token_file.write_all(
            connection
                .token()
                .authorization_header()
                .as_str()
                .as_bytes(),
        )?;
        token_file.sync_all()?;
    }
    Ok(rtk_api::dto::SecretIngestPlan {
        custodian_socket: connection.socket().to_string_lossy().into_owned(),
        request,
        proposal,
    })
}

async fn stage_restore(
    connection: &crate::custody::CreatorConnection,
    backup: &rtk_proto::CustodyBackup,
) -> Result<crate::ingest_http::HttpImportPlan> {
    let body = serde_json::to_vec(backup).map_err(|_| Error::malformed("custody backup"))?;
    custodian_request(connection, "/v1/restores", body).await
}

/// Shared by preflight and the creator. No value, grant or plan is consumed.
pub(super) fn check_entry(
    context: &DispatchContext,
    input: &rtk_api::dto::SecretPutRequest,
    principal: rtk_types::PrincipalId,
) -> Result<()> {
    let peer = peer(context)?;
    if peer.ingests_locally().is_ok() {
        return Err(Error::absent(
            "local entry on another machine needs a configured remote custodian",
        ));
    }
    if input.metadata.origin != IngestOrigin::Import
        || input.metadata.recipients != [principal]
        || input.generate.is_some()
        || input.exchange.is_some()
    {
        return Err(Error::denied(
            "for entry at the remote custodian use import and name only your own principal",
        ));
    }
    if !(1..=rtk_custodian::serve::MAX_VALUE_BYTES).contains(&input.metadata.value_len) {
        return Err(Error::malformed(
            "supply value_len in bytes, from 1 byte through 1 MiB",
        ));
    }
    #[cfg(feature = "remote-custodian")]
    if let Some(reason) = peer.withheld() {
        return Err(Error::refused(Outcome::UnsupportedForRecipient, reason));
    }
    peer.checks_named_keys().map_err(|_| Error::absent(
        "run rtkd remote-custodian trust on the custodian's machine and restart it before preparing an entry",
    ))
}

async fn prepare_put(
    input: rtk_api::dto::SecretPutRequest,
    endpoint: Arc<crate::endpoint::EndpointRuntime>,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let principal = endpoint.principal();
    let origin = endpoint
        .endpoint()
        .space_info(input.metadata.space)
        .await
        .map_err(domain)?;
    endpoint
        .sequencer()
        .await?
        .refresh_secret_authority(input.metadata.space)
        .await
        .map_err(crate::secret_reception::feed_error)?;
    endpoint
        .endpoint()
        .secret_gate_state(input.metadata.space, "secret:create".into())
        .await
        .and_then(|state| state.require())
        .map_err(|error| crate::endpoint::assembly(error, "secret creation authority"))?;
    // `import` streams the value from the CLI; `generate` has the custodian create it at
    // activation; `exchange` streams the authorization code the custodian redeems at
    // activation (§7.11 "create").
    // Who else receives it: their custodians come from KT, never from the caller. An import for
    // others alone, or for this principal's other device, is one "from another device": this
    // custodian passes the value on and keeps no use of it.
    let remote_entry = input.source == SecretInputSource::Custodian;
    if remote_entry {
        check_entry(&context, &input, principal)?;
        if matches!(endpoint.enrolls_as(), crate::endpoint::EnrollAs::Bridge(_)) {
            peer(&context)?.require_bridge(principal).await?;
        }
    }
    let mut metadata = input.metadata;
    let mut named = metadata.recipients.clone();
    named.sort_unstable();
    named.dedup();
    if named.is_empty() || named.len() != metadata.recipients.len() || named.len() > recipients::MAX
    {
        return Err(Error::refused(Outcome::PolicyDenied, "secret recipients"));
    }
    let local = metadata.origin != IngestOrigin::ImportFromDevice
        && metadata.recipients.contains(&principal);
    if metadata.origin == IngestOrigin::Import && !local {
        metadata.origin = IngestOrigin::ImportFromDevice;
    }
    // Who makes a secret for itself is held to the same rule as whoever receives one.
    if local {
        crate::bound_use::require_member(endpoint.endpoint(), metadata.space).await?;
    }
    let others: Vec<_> = metadata
        .recipients
        .iter()
        .copied()
        .filter(|recipient| !local || *recipient != principal)
        .collect();
    let created = match (
        metadata.origin,
        input.generate,
        &input.exchange,
        &input.mint,
    ) {
        (IngestOrigin::Import | IngestOrigin::ImportFromDevice, None, None, None) => None,
        (IngestOrigin::Generate, Some(spec), None, None) if metadata.value_len == 0 => {
            let spec = creation::generate_spec(spec);
            if !spec.creates(metadata.kind) {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "the generated value is not of the secret's kind",
                ));
            }
            Some(creation::Creation::Generate(spec))
        }
        (IngestOrigin::Exchange, None, Some(exchange), None) if metadata.value_len > 0 => Some(
            creation::Creation::Exchange(creation::exchange_target(exchange)?),
        ),
        (IngestOrigin::Exchange, None, None, Some(mint))
            if metadata.value_len == 0 && !remote_entry =>
        {
            Some(creation::Creation::Mint(Box::new(
                creation::mint_target(mint, &metadata, &context).await?,
            )))
        }
        _ => {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "secret creation origin",
            ));
        }
    };
    // These rest on what the custodian itself checks of the person's decision.
    if others.is_empty()
        && matches!(created, None | Some(creation::Creation::Mint(_)))
        && !remote_entry
    {
        let custodian = peer(&context)?;
        if custodian.needs_import_evidence(principal)? {
            recipients::check_import_device(&endpoint, custodian).await?;
        }
    }
    let releases = if others.is_empty() {
        Ok(())
    } else {
        require_native(&endpoint)?;
        recipients::checkable(&endpoint, peer(&context)?).await
    };
    if metadata
        .recipient_devices
        .keys()
        .any(|p| !others.contains(p))
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "choose a device only for a remote recipient; for your own other device use import-from-device",
        ));
    }
    let carry = others.iter().any(|who| !origin.members.contains(who));
    let contact = if carry {
        let [recipient] = metadata.recipients.as_slice() else {
            return Err(Error::refused(
                Outcome::UnsupportedForRecipient,
                "seal a carried gift to one final recipient",
            ));
        };
        if metadata.policy.max_relay_depth == 0
            || metadata.policy.relay_to != [rtk_proto::RelayTarget::Principal(*recipient)]
        {
            return Err(Error::refused(
                Outcome::NotAdmitted,
                "allow onward delivery only to the named final recipient with at least one hop",
            ));
        }
        recipients::contact(&endpoint, metadata.space, *recipient, true).await?
    } else {
        metadata.space
    };
    let found =
        recipients::custodians(&endpoint, contact, &others, &metadata.recipient_devices).await;
    let others = match (releases, found) {
        (Ok(()), found) => found?,
        // Another agent of this installation has the same custodian, which needs nobody's word on
        // whose key its own is.
        (Err(_), Ok(found)) if recipients::own_custodian(peer(&context)?, &found).await? => found,
        (Err(refused), _) => return Err(refused),
    };
    // The slot this put fills: a new handle, or the next generation of an active secret the
    // caller created in this space (§7.11 "rotate"). A rotation by import keeps its lineage
    // (R-CONT); a generated value is independent and starts its own (R-IND′).
    // A rotation reads the active generation under the handle's write lock, held until its
    // own record is written, so two rotations of one handle cannot both take the same
    // generation.
    let rotating = match input.rotates {
        Some(handle) => Some(crate::secret_state::lock(handle).await),
        None => None,
    };
    let (slot, current) = match input.rotates {
        None => (Slot::new(principal, random())?, None),
        Some(handle) => {
            let current = crate::secret_state::load(&context.state_dir, handle)?;
            if current.creator.principal != principal
                || current.space != metadata.space
                || (current.payload.is_none() && current.outbox.is_none())
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "only an active secret its creator holds rotates",
                ));
            }
            crate::secret_ends::require_givable(&context, &endpoint, &current).await?;
            let pending = crate::secret_state::load_rotation(&context.state_dir, handle)?;
            if let Some(pending) = &pending {
                creation::require_exchange_over(pending, &context, &endpoint).await?;
            }
            // One rotation at a time: a pending one is activated, or lapses with its proposal,
            // before another is prepared; it is never silently replaced. One whose exchange is over
            // was activated, and its code is spent.
            if let Some(pending) = &pending
                && pending.policy.generation > current.policy.generation
                && pending.exchanging.is_none()
                && !pending.rotation_lapsed(endpoint.endpoint().now())
            {
                return crate::api::reported(
                    OperationId::SecretPut,
                    Outcome::CeremonyRequired,
                    Some(pending.proposal.id),
                    Some("a rotation of this secret awaits its activation"),
                );
            }
            // Both files are durable before any upload. An abandoned proposal may already
            // have registered its version, even when the upload reply was lost.
            let mut last = current.policy.generation;
            if let Some(pending) = pending {
                last = last.max(pending.policy.generation);
                crate::secret_ends::finish_import(peer(&context)?, &pending).await?;
            }
            let next = last.0.checked_add(1).ok_or_else(|| {
                Error::refused(Outcome::PolicyDenied, "secret generation exhausted")
            })?;
            (
                Slot {
                    nonce: current
                        .authority
                        .as_ref()
                        .map(|authority| authority.statement.nonce)
                        .ok_or_else(|| Error::malformed("secret policy authority"))?,
                    handle,
                    generation: Generation(next),
                    // Generated and issuer-minted values are independent (R-IND′).
                    lineage: match created {
                        None => current.policy.lineage,
                        Some(_) => LineageId::from_bytes(random()),
                    },
                },
                Some(current),
            )
        }
    };
    // A bound-use adapter this binary does not include is an absent optional capability,
    // `secret.adapter.<id>` (§23.4).
    if let Some(bound) = metadata
        .policy
        .bound_uses
        .iter()
        .find(|bound| rtk_custodian::adapter::built(&bound.adapter).is_none())
    {
        let named = bound.adapter.len() <= 64
            && bound
                .adapter
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        return crate::api::reported(
            OperationId::SecretPut,
            Outcome::CapabilityAbsent,
            None,
            Some(&if named {
                format!("secret.adapter.{} is not built", bound.adapter)
            } else {
                "the bound-use adapter is not built".to_owned()
            }),
        );
    }
    let (record, request) = plan_record(
        &metadata,
        input.source,
        created.as_ref(),
        &slot,
        current.as_ref(),
        &Recipients {
            others,
            local,
            carry,
        },
        rtk_custodian::serve::IMPORT_PROPOSAL_LIFETIME,
        &endpoint,
        &context,
    )
    .await?;
    let (policy, proposal) = (record.policy.clone(), record.proposal.clone());
    if rtk_secrets::policy::ControllerGrant::top_up(&policy).is_some() {
        let own = endpoint.endpoint().controller_set().await.map_err(domain)?;
        let another = endpoint
            .endpoint()
            .can_second_top_up(record.space, endpoint.principal())
            .await
            .map_err(domain)?;
        if own.keys().len() < 2 && !another {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this many more uses need a second signature, and there is nobody to give it: put a new secret instead",
            ));
        }
        if another {
            // Asked now, so that the answer can be there when the owner confirms.
            second_top_up(&endpoint, &policy, &proposal, record.space).await?;
        }
    }
    let creator = record.creator.clone();
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    let _write = match rotating {
        Some(write) => write,
        None => crate::secret_state::lock(policy.handle).await,
    };
    // Reserve before saving. A refused entry must not leave an activation or
    // block the next rotation. A lost reply leaves only a short-lived empty plan.
    let entry = if remote_entry {
        use rtk_custodian::protocol::{GateAnswer, GateCall};
        match custodian
            .gate(GateCall::PlanEntry {
                creator: creator.clone(),
                request: request.clone(),
                expires: proposal.expiry,
            })
            .await?
        {
            GateAnswer::Entry(id) => Some(id),
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(
                    outcome,
                    "the remote custodian refused this entry plan",
                ));
            }
            _ => return Err(Error::malformed("remote entry plan")),
        }
    } else {
        None
    };
    // A rotation waits beside the active generation, which stays usable until it activates.
    match input.rotates {
        None => crate::secret_state::save(&context.state_dir, &record)?,
        Some(_) => crate::secret_state::save_rotation(&context.state_dir, &record)?,
    }
    if let Some(entry) = entry {
        return crate::api::completed(
            OperationId::SecretPut,
            rtk_api::dto::SecretPutResult::Remote {
                entry,
                proposal: proposal.id,
                expires: proposal.expiry,
                next: format!(
                    "On the custodian's machine run rtk --state-dir DIR secret put --entry {entry}. Then confirm proposal {} on a separate device.",
                    proposal.id
                ),
            },
        );
    }
    if let Some(creation::Creation::Generate(spec)) = &created {
        // Nothing is uploaded. A generated value's creation needs a ceremony only for the
        // controller grants its pass-through uses carry (§7.11, §20.1), and where it goes to
        // somebody else, so that the person reads how it ends for them ([`render_activation`]).
        // Without either, the custodian generates it now, under the creator's `secret:create`
        // authority.
        if !shared(&policy)
            && !policy.acknowledgments.accept_unevidenced_recovery
            && !policy
                .uses
                .iter()
                .any(|clause| policy.needed_grant(clause).is_some())
        {
            let decision = creation::CreationDecision {
                creation: creation::Creation::Generate(*spec),
                display_name: request.display_name.clone(),
                declared_entropy_bits: request.declared_entropy_bits,
                policy: policy.clone(),
            };
            crate::secret_ends::require_givable(&context, &endpoint, &record).await?;
            let answer = creation::create(&record, decision, &context, None).await?;
            let (record, message) = install(&context, &endpoint, record, answer, None).await?;
            let handle = record
                .payload
                .as_ref()
                .map(|payload| payload.handle.clone())
                .ok_or_else(|| Error::malformed("generated secret"))?;
            return crate::api::completed(
                OperationId::SecretPut,
                rtk_api::dto::SecretPutResult::Created(rtk_api::dto::SecretCreated {
                    secret: view(record.public.as_deref(), &handle)?,
                    generation: record.policy.generation,
                    message,
                }),
            );
        }
        drop(_write);
        // The custodian generates the value once the creator's confirming device activates the
        // proposal and grants its pass-through uses.
        return crate::api::reported(
            OperationId::SecretPut,
            Outcome::CeremonyRequired,
            Some(proposal.id),
            Some(&format!(
                "Confirm activation to generate the secret. It expires by {} including the space's retention limit measured from proposal creation.",
                policy.expires.rfc3339()
            )),
        );
    }
    drop(_write);
    if let Some(creation::Creation::Mint(target)) = &created {
        // Nothing is uploaded here either, and nothing was asked of the issuer yet.
        return crate::api::reported(
            OperationId::SecretPut,
            Outcome::CeremonyRequired,
            Some(proposal.id),
            Some(&format!(
                "No token exists yet. Confirm this proposal on your separate device to have one issued with the key {:?}. It is usable here until {}.",
                target.key_name,
                policy.expires.rfc3339()
            )),
        );
    }
    let connection = custodian.http_creator(principal).await?;
    let import = crate::ingest_http::HttpImport { creator, request };
    let plan = prepare_import(&connection, &import).await?;
    let plan = handoff(&connection, plan.request, Some(proposal.id))?;
    crate::api::completed(
        OperationId::SecretPut,
        rtk_api::dto::SecretPutResult::Handoff(plan),
    )
}

async fn prepare_import(
    connection: &crate::custody::CreatorConnection,
    import: &crate::ingest_http::HttpImport,
) -> Result<crate::ingest_http::HttpImportPlan> {
    let body =
        serde_json::to_vec(import).map_err(|_| Error::malformed("secret import metadata"))?;
    custodian_request(connection, "/v1/imports", body).await
}

/// POST `body` to the custodian's creator listener and read the plan it answers.
async fn custodian_request(
    connection: &crate::custody::CreatorConnection,
    route: &str,
    body: Vec<u8>,
) -> Result<crate::ingest_http::HttpImportPlan> {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    let stream = rtk_ipc::connect_stream(connection.socket()).await?;
    let peer = rtk_ipc::peer_credentials(&stream)?;
    if peer.uid != connection.uid() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "custodian creator peer",
        ));
    }
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Error::refused(Outcome::TargetUnavailable, "custodian import channel"))?;
    let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let _ = driver.await;
    }));
    let request = Request::builder()
        .method("POST")
        .uri(route)
        .header(http::header::HOST, "localhost")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(
            http::header::AUTHORIZATION,
            connection.token().authorization_header().as_str(),
        )
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| Error::malformed("custodian import request"))?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| Error::refused(Outcome::TargetUnavailable, "custodian import channel"))?;
    let status = response.status();
    let bytes = http_body_util::Limited::new(response.into_body(), 16 * 1024)
        .collect()
        .await
        .map_err(|_| Error::refused(Outcome::TargetUnavailable, "custodian import response"))?
        .to_bytes();
    if status != http::StatusCode::OK {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "custodian import plan",
        ));
    }
    if let Ok(plan) = serde_json::from_slice(&bytes) {
        return Ok(plan);
    }
    if let Ok(rtk_custodian::protocol::IngestAnswer::Refused(outcome)) =
        serde_json::from_slice(&bytes)
    {
        return Err(Error::refused(outcome, "custodian import plan"));
    }
    Err(Error::malformed("custodian import plan"))
}

/// Whom a secret is sealed to beside its metadata: the custodians of others, from their KT
/// entries, and whether this device's own is one.
struct Recipients {
    carry: bool,
    others: Vec<rtk_sdk::SecretRecipient>,
    local: bool,
}

/// This device's own custodian alone.
const OWN: Recipients = Recipients {
    carry: false,
    others: Vec::new(),
    local: true,
};

/// The record and the custodian request of one generation of a secret, unsaved: what
/// `secret.put` and a secret drop box's deposits are both created from.
#[allow(clippy::too_many_arguments)]
async fn plan_record(
    metadata: &rtk_api::dto::SecretMetadataInput,
    source: SecretInputSource,
    created: Option<&creation::Creation>,
    slot: &Slot,
    current: Option<&crate::secret_state::Record>,
    Recipients {
        others,
        local,
        carry,
    }: &Recipients,
    proposal_lifetime: rtk_types::DurationMs,
    endpoint: &Arc<crate::endpoint::EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<(crate::secret_state::Record, IngestRequest)> {
    let principal = endpoint.principal();
    crate::secret_state::require_bound(
        endpoint.enrolls_as(),
        metadata.policy.contained_uses.is_empty() && metadata.policy.veiled_uses.is_empty(),
    )?;
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    // Only a metadata reservation may cross machines. Drop boxes and all
    // other creation paths still require a custodian on this host.
    if source != SecretInputSource::Custodian {
        custodian.ingests_locally()?;
    }
    let info = custodian.describe().await?;
    let agent = endpoint
        .endpoint()
        .identity()
        .await
        .map_err(domain)?
        .credential
        .statement
        .kind
        == rtk_proto::PrincipalKind::Agent;
    // In the order the creator named them.
    let (recipients, custodians): (Vec<_>, Vec<_>) = metadata
        .recipients
        .iter()
        .filter_map(|recipient| {
            let other = others.iter().find(|other| other.principal == *recipient);
            let (agent, device, custodian_key) = match other {
                Some(other) => (other.agent, other.device, other.custodian_key),
                None => local.then_some((agent, endpoint.device(), info.identity.custodian_key))?,
            };
            Some((
                Recipient {
                    device: Some(device),
                    principal: *recipient,
                    agent,
                    custodian: custodian_key.into(),
                },
                CustodianRecipient {
                    principal: *recipient,
                    device,
                    custodian_key,
                },
            ))
        })
        .unzip();
    // A custodian holds each secret for one of its principals: agents of one installation share a
    // custodian, and the end of a secret for one of them would be its end for the other.
    let present = info.identity.custodian_key;
    let keepers: std::collections::BTreeSet<_> = custodians
        .iter()
        .map(|recipient| match recipient.custodian_key {
            key if info.identity.earlier.contains(&key) => present.to_bytes(),
            key => key.to_bytes(),
        })
        .collect();
    if keepers.len() != custodians.len() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "two of these recipients keep their secrets with the same custodian, as agents of one installation do: put the value once for each of them, and it still counts as one",
        ));
    }
    if *local
        && !metadata.policy.veiled_uses.is_empty()
        && let Some(reason) = info.veiled_unavailable()
    {
        tracing::warn!(target: "rtk_service", %reason, "refused a secret with a veiled use");
    }
    // The message burns at the retention ceiling (§8.5). Its sequencing time
    // is not known yet, so sign the conservative deadline from proposal time.
    let ceiling = endpoint
        .endpoint()
        .managed_policy(metadata.space)
        .await
        .map_err(domain)?
        .retention_ceiling;
    let created_at = endpoint.endpoint().now();
    let revocation_freshness = endpoint
        .endpoint()
        .security_bounds()
        .await
        .map_err(domain)?
        .revocation_feed_freshness();
    let mut policy = policy_from_input(
        metadata,
        principal,
        recipients,
        current.map(|record| &record.policy),
        slot,
        // Whether another host builds the cell is for its custodian to say at the use.
        !local || !matches!(info.t_cell, rtk_custodian::TCellStatus::Unavailable { .. }),
        revocation_freshness,
        custodian,
    )
    .await?;
    for clause in &policy.uses {
        context.config.require_shared_hosting(clause)?;
    }
    if policy.acknowledgments.accept_unevidenced_recovery {
        let previous = current.filter(|_| created.is_some()).ok_or_else(|| {
            Error::refused(
                Outcome::PolicyDenied,
                "only an independent replacement can waive the live value limit",
            )
        })?;
        policy.acknowledgments.recovery = Some(
            recovery_shown(
                custodian,
                policy.handle,
                previous.policy.generation,
                principal,
            )
            .await?
            .ok_or_else(|| Error::refused(Outcome::NotFound, "replacement recovery disclosure"))?,
        );
    }
    if *carry {
        if policy.budget.mode == BudgetMode::Sequenced {
            return Err(Error::refused(
                Outcome::SecretBudgetUnreachable,
                "a carried gift cannot spend the original space's register",
            ));
        }
        policy.carry_key = Some(Box::new(endpoint.endpoint().device_key()));
    }
    if let Some(read) = policy.uses.iter().find(|c| c.twin.is_some()) {
        let absent = || {
            Error::refused(
                Outcome::CapabilityAbsent,
                "a twin needs a reviewed pair exchange with issuer settlement",
            )
        };
        let Some(creation::Creation::Exchange(target)) = created else {
            return Err(absent());
        };
        if target.settlement_url.is_none()
            || policy.require_charged
            || policy.relay.is_some()
            || policy.uses.iter().filter(|c| c.twin.is_some()).count() != 1
            || !rtk_custodian::adapter::twin_review::listed_issuer(read, &target.token_url)
        {
            return Err(absent());
        }
    }
    if let Some(limit) = ceiling {
        policy.expires = policy.expires.min(created_at.saturating_add(limit));
    }
    policy.validate(created_at).map_err(domain)?;
    endpoint
        .endpoint()
        .secret_burn(metadata.space, policy.expires)
        .await
        .map_err(domain)?;
    if !others.is_empty() {
        let client = endpoint.sequencer().await?;
        recipients::admit(&client, metadata.space, &policy, slot.nonce, others).await?;
    }
    // Every agent of the installation uses its custodian, whose destinations the operator pinned
    // in the installation's own directory.
    let provisioned = &network_directory(context, endpoint).await;
    if *local
        && !matches!(&context.custodian, Some(peer) if peer.names_own_network())
        && let Some(closed) =
            crate::custody::closed_ports(provisioned, policy.uses.iter().filter_map(sent_to))?
    {
        for (protocol, port) in &closed.missing {
            rtk_custodian::note_closed_port(rtk_env::log::Step::Custodian, *protocol, *port);
        }
        return Err(closed.refusal());
    }
    // A file that only opens ports names no destination that a secret would have to be among.
    let named = crate::custody::network_provision(provisioned)?
        .filter(|provision| !provision.destinations.is_empty());
    if let Some(provision) = named {
        for clause in &mut policy.uses {
            if sent_to(clause).is_none() {
                continue;
            }
            if let Destination::Origin {
                origin,
                identity_pin,
            } = &mut clause.destination
            {
                let destination = provision
                    .destinations
                    .iter()
                    .find(|destination| destination.origin == *origin);
                // A destination only another custodian reaches is that custodian's to allow.
                match destination {
                    Some(destination)
                        if *identity_pin != [0; 32] && *identity_pin != destination.spki =>
                    {
                        return Err(Error::refused(
                            Outcome::PolicyDenied,
                            "the creator and operator pinned different servers",
                        ));
                    }
                    Some(destination) => *identity_pin = destination.spki,
                    None if *local => {
                        return Err(Error::refused(
                            Outcome::PolicyDenied,
                            "the custodian's network file (`rtk operator show custodian-network`) names its destinations, and this secret's is not among them",
                        ));
                    }
                    None => {}
                }
            }
        }
    } else if *local && !matches!(&context.custodian, Some(peer) if peer.names_own_network()) {
        // The operator named no destination, so no internal one either (PC-76).
        for origin in policy.uses.iter().filter_map(sent_to) {
            let target = rtk_net::Destination::parse(origin).map_err(domain)?;
            if target.is_internal_address() {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Custodian,
                    "the secret's destination is an internal address the operator did not name",
                    port = target.port()
                );
                return Err(Error::refused(
                    Outcome::ProhibitedCombination {
                        rule: "PC-76".parse().map_err(domain)?,
                    },
                    "a secret goes to no internal address that the operator did not allow in the custodian's network file (`rtk operator show custodian-network`)",
                ));
            }
        }
    }
    // The secret's policy issuer: a new one for a new secret. A rotation is signed by the same
    // issuer, so every generation verifies under the root its custodians already hold.
    let (issuer, wrapped, root) = match current {
        None => {
            let (issuer, wrapped) = crate::secret_state::new_issuer(
                endpoint.policy_keys(true).await?.as_ref(),
                policy.handle,
            )?;
            let root = issuer.root().map_err(domain)?;
            (issuer, wrapped, root)
        }
        Some(current) => (
            crate::secret_state::issuer(endpoint.policy_keys(false).await?.as_ref(), current)?,
            current.issuer.clone(),
            current.creator.root,
        ),
    };
    let authority = endpoint
        .endpoint()
        .sign_onward_authority(
            slot.nonce,
            slot.generation,
            metadata.space,
            metadata.origin,
            *root.as_bytes(),
            policy.relay.as_ref().map(|_| {
                policy
                    .recipients
                    .iter()
                    .filter(|r| {
                        policy.relayable_to(&rtk_proto::RelayTarget::Principal(r.principal))
                    })
                    .filter_map(|r| r.device)
                    .collect()
            }),
        )
        .await
        .map_err(domain)?;
    let bundle = crate::secret_state::policy_bundle(
        &policy,
        &issuer,
        endpoint.endpoint().now(),
        endpoint
            .endpoint()
            .security_bounds()
            .await
            .map_err(domain)?,
    )?;
    let request = IngestRequest {
        space: metadata.space,
        display_name: metadata.display_name.clone(),
        kind: metadata.kind,
        origin: metadata.origin,
        declared_entropy_bits: metadata.declared_entropy_bits,
        policy: bundle,
        recipients: custodians.clone(),
        value_len: metadata.value_len,
    };
    let creator = CreatorContext {
        principal,
        root,
        // The remote listener sets the actual source on its own machine.
        source: match source {
            SecretInputSource::Stdin | SecretInputSource::Custodian => ValueSource::Stdin,
            SecretInputSource::File => ValueSource::File,
            SecretInputSource::Terminal => ValueSource::Terminal,
        },
        unconfined_same_user_agent: context.classes.enforcement != rtk_types::EnforcementClass::X2,
    };
    // An import's proposal decides the bare policy; any other path's, the creation too.
    let decision = match created {
        None => rtk_codec::to_vec(&policy).map_err(domain)?,
        Some(creation) => rtk_codec::to_vec(&creation::CreationDecision {
            creation: {
                let mut path = creation.clone();
                if let Some(handle) = metadata.policy.bound_uses.iter().find_map(|b| b.twin) {
                    let creation::Creation::Exchange(target) = &mut path else {
                        return Err(Error::refused(
                            Outcome::CapabilityAbsent,
                            "paired exchange required",
                        ));
                    };
                    let mut other = policy.clone();
                    other.handle = handle;
                    other.lineage = LineageId::from_bytes(random());
                    other.uses.retain(|u| u.twin.is_some());
                    for clause in &mut other.uses {
                        clause.twin = Some(rtk_custodian::ingest::version_id(
                            policy.handle,
                            policy.generation,
                        ));
                    }
                    other.reveal = rtk_secrets::policy::Reveal::Never;
                    // The other half replaces in a slot of its own, or in none.
                    if let Some(previous) = current
                        && other.acknowledgments.accept_unevidenced_recovery
                    {
                        let shown = recovery_shown(
                            custodian,
                            handle,
                            previous.policy.generation,
                            principal,
                        )
                        .await?;
                        other.acknowledgments.accept_unevidenced_recovery = shown.is_some();
                        other.acknowledgments.recovery = shown;
                    }
                    other.validate(created_at).map_err(domain)?;
                    target.companion = Some(Box::new(other));
                }
                path
            },
            display_name: request.display_name.clone(),
            declared_entropy_bits: request.declared_entropy_bits,
            policy: policy.clone(),
        })
        .map_err(domain)?,
    };
    let proposal = rtk_proto::Proposal {
        id: rtk_custodian::ingest::proposal_id(&policy).map_err(domain)?,
        class: rtk_proto::CeremonyClass::SecretActivation,
        principal,
        decision,
        created_at,
        expiry: policy
            .expires
            .min(created_at.saturating_add(proposal_lifetime)),
    };
    let record = crate::secret_state::Record {
        space: request.space,
        creator,
        policy,
        issuer: wrapped,
        public: None,
        proposal,
        payload: None,
        activation: None,
        grants: Vec::new(),
        disclosure: Default::default(),
        signers: others
            .iter()
            .map(|other| (other.custodian_key, other.statement_key))
            .collect(),
        recipients: custodians,
        authority: Some(authority),
        // Nobody else can hold a generation that never left this device.
        replaces: current
            .filter(|current| {
                current.replaces.is_some() || crate::secret_ends::elsewhere(endpoint, current)
            })
            .map(|current| current.policy.generation),
        replaced: false,
        outbox: None,
        held: false,
        exchanging: None,
        spent_rotation: false,
        retire_exchanges: Vec::new(),
    };
    Ok((record, request))
}

/// The record a secret drop box's deposit becomes, and the request the custodian imports it
/// under: a new secret of the box's declared metadata, made from `nonce`, which names the deposit,
/// so that importing it again finds it. The record is kept before the custodian is asked, and its request is remade
/// from it on a retry.
pub(crate) async fn plan_deposit(
    metadata: &rtk_api::dto::SecretMetadataInput,
    nonce: [u8; 32],
    endpoint: &Arc<crate::endpoint::EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<(crate::secret_state::Record, IngestRequest)> {
    let mut slot = Slot::new(endpoint.principal(), nonce)?;
    let handle = slot.handle;
    // One lineage per deposit: two depositors' values are unrelated.
    slot.lineage = LineageId::from_bytes(*handle.as_bytes());
    let _write = crate::secret_state::lock(handle).await;
    crate::secret_state::require_not_ended(&context.state_dir, handle)?;
    let (mut record, mut request) = plan_record(
        metadata,
        SecretInputSource::Stdin,
        None,
        &slot,
        None,
        &OWN,
        DEPOSIT_PROPOSAL,
        endpoint,
        context,
    )
    .await?;
    match crate::secret_state::load(&context.state_dir, handle) {
        Ok(held) => {
            // The same deposit again: the custodian is asked under the record already kept.
            let keys = endpoint.policy_keys(false).await?;
            request.policy = crate::secret_state::policy_bundle(
                &held.policy,
                &crate::secret_state::issuer(keys.as_ref(), &held)?,
                endpoint.endpoint().now(),
                endpoint
                    .endpoint()
                    .security_bounds()
                    .await
                    .map_err(domain)?,
            )?;
            record = held;
        }
        Err(error) if error.outcome() == Outcome::NotFound => {
            crate::secret_state::save(&context.state_dir, &record)?;
        }
        Err(error) => return Err(error),
    }
    Ok((record, request))
}

/// Keep the whole time to activate a deposited secret ahead of its creator, who is told of it only
/// once its box was redeemed and its space takes the notice: a custodian that is away or a growth
/// nobody confirmed can take longer than that time. The proposal keeps its ID, which names the
/// policy it decides, and the time it was made: a confirmation signed since then stays good.
pub(crate) async fn renew_deposit(
    handle: SecretHandleId,
    endpoint: &Arc<crate::endpoint::EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<()> {
    let _write = crate::secret_state::lock(handle).await;
    if crate::secret_state::load_end(&context.state_dir, handle)?.is_some() {
        return Ok(());
    }
    let mut record = match crate::secret_state::load(&context.state_dir, handle) {
        Ok(record) if record.activation.is_none() => record,
        Ok(_) => return Ok(()),
        Err(error) if error.outcome() == Outcome::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let expiry = record
        .policy
        .expires
        .min(endpoint.endpoint().now().saturating_add(DEPOSIT_PROPOSAL));
    // Once a day is enough.
    if record
        .proposal
        .expiry
        .saturating_add(rtk_types::DurationMs::from_days(1))
        > expiry
    {
        return Ok(());
    }
    record.proposal.expiry = expiry;
    crate::secret_state::save(&context.state_dir, &record)
}

/// Refuse a box's intake metadata at creation as `secret.put` would refuse it.
pub(crate) async fn check_intake(
    metadata: &rtk_api::dto::SecretMetadataInput,
    endpoint: &Arc<crate::endpoint::EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<()> {
    let principal = endpoint.principal();
    if metadata.origin != IngestOrigin::Import
        || metadata.value_len != 0
        || metadata.recipients != [principal]
        || !metadata.recipient_devices.is_empty()
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a box imports for its creator and names no value",
        ));
    }
    endpoint
        .endpoint()
        .secret_gate_state(metadata.space, "secret:create".into())
        .await
        .and_then(|state| state.require())
        .map_err(|error| crate::endpoint::assembly(error, "secret creation authority"))?;
    let slot = Slot::new(principal, random())?;
    plan_record(
        metadata,
        SecretInputSource::Stdin,
        None,
        &slot,
        None,
        &OWN,
        DEPOSIT_PROPOSAL,
        endpoint,
        context,
    )
    .await
    .map(drop)
}

/// How long the creator has to activate a deposited secret.
const DEPOSIT_PROPOSAL: rtk_types::DurationMs = rtk_types::DurationMs::from_days(7);

/// The handle, generation and lineage a new policy names.
struct Slot {
    /// What the handle is made of, with its creator.
    nonce: [u8; 32],
    handle: SecretHandleId,
    generation: Generation,
    lineage: LineageId,
}
impl Slot {
    /// The first generation of a new secret of `creator`'s, in a lineage of its own.
    fn new(creator: rtk_types::PrincipalId, nonce: [u8; 32]) -> Result<Self> {
        Ok(Self {
            nonce,
            handle: rtk_proto::secret_handle_id(creator, &nonce).map_err(domain)?,
            generation: Generation(1),
            lineage: LineageId::from_bytes(random()),
        })
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
    bytes
}

/// Creation and narrowing use the same adapter grammar and exact destinations.
pub(super) fn use_clauses(
    input: &rtk_api::dto::SecretPolicyInput,
    generation: Option<Generation>,
) -> Result<Vec<UseClause>> {
    let mut uses = Vec::new();
    for (index, contained) in input.contained_uses.iter().enumerate() {
        let (form, position) = match &contained.form {
            rtk_api::dto::ContainedForm::HttpHeader { name } => {
                (ContainedForm::HttpHeader, name.clone())
            }
            rtk_api::dto::ContainedForm::HttpBasic {} => (ContainedForm::HttpBasic, String::new()),
            rtk_api::dto::ContainedForm::FormFill { field } => {
                (ContainedForm::FormFill, field.clone())
            }
            rtk_api::dto::ContainedForm::Env { name } => (ContainedForm::Env, name.clone()),
            rtk_api::dto::ContainedForm::File { path } => (ContainedForm::File, path.clone()),
            rtk_api::dto::ContainedForm::Stdin {} => (ContainedForm::Stdin, String::new()),
        };
        let (destination, method, path_prefix) = match &contained.destination {
            rtk_api::dto::SecretDestination::Origin {
                origin,
                method,
                path_prefix,
            } => {
                let normalized = rtk_net::Origin::parse(origin).map_err(domain)?;
                if !origin.starts_with("https://") || normalized.as_str() != origin {
                    return Err(Error::malformed("exact HTTPS secret origin"));
                }
                // The API supplies an origin, not an SPKI pin. Zero selects ordinary
                // certificate validation against the custodian's configured trust roots.
                (
                    Destination::Origin {
                        origin: normalized.as_str().to_owned(),
                        identity_pin: [0; 32],
                    },
                    method.clone(),
                    path_prefix.clone(),
                )
            }
            rtk_api::dto::SecretDestination::Executable { digest, arguments } => (
                Destination::Executable {
                    digest: *digest,
                    arguments: arguments.clone(),
                },
                None,
                None,
            ),
        };
        let process = matches!(
            form,
            ContainedForm::Env | ContainedForm::File | ContainedForm::Stdin
        );
        if process && !matches!(destination, Destination::Origin { .. }) {
            return Err(Error::refused(
                Outcome::UnsupportedForRecipient,
                "a program gets a value itself only in a veiled use; name the origin it calls, and `rtk run` gives it a placeholder",
            ));
        }
        match form {
            ContainedForm::Env => crate::forms::check_variable(&position)?,
            ContainedForm::File
                if !position
                    .strip_prefix("/tmp/")
                    .is_some_and(crate::sandbox::valid_file_name)
                    || position == "/tmp/rtk-proxy-ca.pem" =>
            {
                return Err(Error::malformed(
                    "a run keeps the file with the placeholder in /tmp, by a plain name",
                ));
            }
            _ => {}
        }
        if input.require_charged {
            return Err(Error::refused(
                Outcome::BoundViolated {
                    parameter: rtk_types::Param::QL,
                },
                "a contained use returns an unrestricted answer, which cannot be charged",
            ));
        }
        let rate = Rate {
            count: u64::from(contained.rate.uses),
            per: contained.rate.per,
        };
        uses.push(UseClause {
            name: format!("contained-{index}"),
            form: UseForm::Contained {
                form,
                position,
                method,
                path_prefix,
            },
            destination,
            class: UseClass::Mediated(MraClass::Mra4),
            parameters: BTreeMap::from([(
                "content_sha256".into(),
                ParameterRule::Text { max_bytes: 64 },
            )]),
            effect: EffectClass::E3,
            charged: false,
            response_alphabet: Charge::bits(1).map_err(domain)?,
            rate: Some(rate),
            twin: None,
        });
    }
    for (index, veiled) in input.veiled_uses.iter().enumerate() {
        uses.push(veiled_clause(index, veiled)?);
    }
    for bound in &input.bound_uses {
        // A policy that charges every mediated answer declares each one's whole alphabet here,
        // or refuses an operation whose answer is too large before anything is imported.
        // So does every other answer to a high-value secret than a key's or a twin's (§25 D3).
        let itself = bound.twin.is_none()
            && rtk_custodian::adapter::built(&bound.adapter).is_some_and(|manifest| {
                !matches!(
                    manifest.kind,
                    rtk_custodian::adapter::AdapterKind::Crypto
                        | rtk_custodian::adapter::AdapterKind::Decrypt
                )
            });
        let charged = bound.charged || input.require_charged || input.high_value && itself;
        let clause = bound_clause(bound, charged, generation)?;
        if input.adapter_domain.as_ref().is_some_and(
            |domain| !matches!(&clause.form, UseForm::Bound { domain: own, .. } if own == domain),
        ) {
            return Err(Error::malformed("secret adapter domain"));
        }
        uses.push(clause);
    }
    if uses.is_empty() || (input.adapter_domain.is_some() && input.bound_uses.is_empty()) {
        return Err(Error::refused(Outcome::Malformed, "secret policy form"));
    }
    Ok(uses)
}

pub(super) fn declared_evidence(input: &rtk_api::dto::SecretMetadataInput) -> CapabilityEvidence {
    CapabilityEvidence {
        kind: input.kind,
        recognized_kind: None,
        policy_decrypts: false,
        policy_mints: false,
        destination_mints: false,
        issuer_scope_mints: false,
        creator_declares_minting: input.creator_declares_minting,
        production: input.production,
    }
}

/// Ask the custodian before signing or predicting the floor. It enforces the same
/// designations independently when the gate brings back a signed policy.
pub(super) async fn classify(
    custodian: &crate::custody::CustodianPeer,
    input: &rtk_api::dto::SecretMetadataInput,
    uses: &[UseClause],
) -> Result<CapabilityEvidence> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    match custodian
        .gate(GateCall::Classify {
            uses: uses.to_vec(),
            evidence: declared_evidence(input),
        })
        .await?
    {
        GateAnswer::Classified(evidence) => Ok(evidence),
        GateAnswer::Refused(outcome) => Err(Error::refused(outcome, "custody classification")),
        _ => Err(Error::malformed("custody classification reply")),
    }
}

/// Give each use the class the custodian's recorded reviews allow (§7.11, §22.3). The custodian
/// that is asked is the one that admits the uses; another with fewer reviews refuses them.
pub(super) async fn classed(
    custodian: &crate::custody::CustodianPeer,
    mut uses: Vec<UseClause>,
) -> Result<Vec<UseClause>> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    if uses.iter().all(|clause| clause.form.is_veiled()) {
        return Ok(uses);
    }
    let classes = match custodian
        .gate(GateCall::AdmissibleClasses { uses: uses.clone() })
        .await?
    {
        GateAnswer::AdmissibleClasses(classes) if classes.len() == uses.len() => classes,
        GateAnswer::Refused(outcome) => return Err(Error::refused(outcome, "use classes")),
        _ => return Err(Error::malformed("use classes reply")),
    };
    for (clause, class) in uses.iter_mut().zip(classes) {
        clause.class = class;
    }
    Ok(uses)
}

/// The recovery sum of a slot at the creating custodian, or `None` where it holds no such version.
async fn recovery_shown(
    custodian: &crate::custody::CustodianPeer,
    handle: SecretHandleId,
    generation: Generation,
    creator: rtk_types::PrincipalId,
) -> Result<Option<rtk_secrets::registry::RecoveryDisclosure>> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    match custodian
        .gate(GateCall::Recovery {
            handle,
            generation,
            creator,
        })
        .await?
    {
        GateAnswer::Recovery(disclosure, _) => Ok(Some(disclosure)),
        GateAnswer::Refused(Outcome::NotFound) => Ok(None),
        GateAnswer::Refused(outcome) => {
            Err(Error::refused(outcome, "replacement recovery disclosure"))
        }
        _ => Err(Error::malformed("replacement recovery disclosure")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn policy_from_input(
    input: &rtk_api::dto::SecretMetadataInput,
    principal: rtk_types::PrincipalId,
    recipients: Vec<Recipient>,
    previous: Option<&UsePolicy>,
    slot: &Slot,
    t_cell: bool,
    revocation_freshness: rtk_types::DurationMs,
    custodian: &crate::custody::CustodianPeer,
) -> Result<UsePolicy> {
    // Veiled execution needs the T-CELL hardware cell (§7.11). Creating a secret that can never
    // be used is refused.
    if !input.policy.veiled_uses.is_empty() && !t_cell {
        return Err(Error::refused(
            Outcome::CapabilityAbsent,
            "veiled uses need the T-CELL hardware cell, which this host does not construct",
        ));
    }
    let handle = slot.handle;
    let uses = classed(
        custodian,
        use_clauses(&input.policy, Some(slot.generation))?,
    )
    .await?;
    let budget = match &input.policy.budget {
        rtk_api::dto::SecretBudgetInput::Carry { add } => {
            let old = previous.filter(|p| p.budget.mode == BudgetMode::Partitioned
                && p.recipients.len() == recipients.len()
                && p.recipients.iter().all(|r| recipients.contains(r)))
                .ok_or_else(|| Error::refused(Outcome::PolicyDenied,
                    "carry requires a partitioned rotation with the same recipients and custodians"))?;
            let mut budget = old.budget.clone();
            // The entire previous allocation fits under the unchanged ceiling,
            // including spends made while this proposal awaits confirmation.
            budget.carry = Some(budget.slices.iter().map(|s| (s.id, s.size)).collect());
            let overflow = || Error::malformed("added uses");
            let mut added = 0u64;
            for more in add {
                let custodian = recipients
                    .iter()
                    .find(|recipient| recipient.principal == more.recipient)
                    .map(|recipient| recipient.custodian)
                    .ok_or_else(|| {
                        Error::refused(Outcome::NotAdmitted, "slice recipient custodian")
                    })?;
                let slice = budget
                    .slices
                    .iter_mut()
                    .find(|slice| slice.custodian == custodian)
                    .ok_or_else(overflow)?;
                slice.size = slice.size.checked_add(more.size).ok_or_else(overflow)?;
                added = added.checked_add(more.size).ok_or_else(overflow)?;
            }
            budget.grown = old.budget.grow(added).map_err(domain)?;
            budget.count = budget
                .count
                .map(|count| count.checked_add(added).ok_or_else(overflow))
                .transpose()?;
            budget
        }
        rtk_api::dto::SecretBudgetInput::None {} => BudgetPolicy {
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
            carry: None,
            grown: None,
        },
        rtk_api::dto::SecretBudgetInput::Sequenced { uses } => BudgetPolicy {
            mode: BudgetMode::Sequenced,
            count: Some(*uses),
            slices: Vec::new(),
            carry: None,
            grown: None,
        },
        rtk_api::dto::SecretBudgetInput::Partitioned { uses, slices } => BudgetPolicy {
            mode: BudgetMode::Partitioned,
            count: Some(*uses),
            slices: slices
                .iter()
                .enumerate()
                .map(|(index, slice)| {
                    let custodian = recipients
                        .iter()
                        .find(|recipient| recipient.principal == slice.recipient)
                        .map(|recipient| recipient.custodian)
                        .ok_or_else(|| {
                            Error::refused(Outcome::NotAdmitted, "slice recipient custodian")
                        })?;
                    // Fresh counts restart at one. Carried counts instead retain the
                    // signed slice ID and basis (CountBudget::carry_into).
                    let digest = rtk_proto::tagged_digest(
                        "ratatoskr.secret.fresh-slice/1",
                        &(handle, slot.generation, index as u64),
                    )
                    .map_err(domain)?;
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&digest[..16]);
                    Ok(SliceGrant {
                        id: SliceId(id),
                        custodian,
                        size: slice.size,
                    })
                })
                .collect::<Result<_>>()?,
            carry: None,
            grown: None,
        },
    };
    let reveal = match input.policy.reveal {
        rtk_api::dto::SecretRevealPolicy::Never => Reveal::Never,
        rtk_api::dto::SecretRevealPolicy::Controller => Reveal::Controller,
        rtk_api::dto::SecretRevealPolicy::HumanRecipient => Reveal::HumanRecipient,
    };
    let mut acknowledgments = Acknowledgments::default();
    for acknowledgement in &input.policy.acknowledgments {
        match acknowledgement {
            rtk_api::dto::SecretAcknowledgment::RevealEquivalent => {
                acknowledgments.reveal_equivalent = true
            }
            rtk_api::dto::SecretAcknowledgment::ReviewedNotTested => {
                acknowledgments.reviewed_not_tested = true
            }
            rtk_api::dto::SecretAcknowledgment::AcceptUnevidencedRecovery => {
                acknowledgments.accept_unevidenced_recovery = true
            }
            rtk_api::dto::SecretAcknowledgment::SameHostCustody => {
                acknowledgments.same_host_custody = true
            }
        }
    }
    let evidence = classify(custodian, input, &uses).await?;
    Ok(UsePolicy {
        handle,
        lineage: slot.lineage,
        creator: principal,
        generation: slot.generation,
        evidence,
        recipients,
        uses,
        relay: (!input.policy.relay_to.is_empty()).then(|| rtk_secrets::policy::RelayPolicy {
            targets: input.policy.relay_to.clone(),
            maximum_depth: input.policy.max_relay_depth,
            approvers: input.policy.relay_approvers.iter().copied().collect(),
        }),
        depth: 0,
        budget,
        expires: input.policy.expiry,
        reveal,
        acknowledgments,
        high_value: input.policy.high_value,
        require_charged: input.policy.require_charged,
        require_attested: input.policy.require_attested,
        q_l: input.policy.q_l,
        carry_key: None,
        // One budget for the whole life of a lineage: a rotation that keeps it divides nothing anew.
        leak_holders: previous
            .filter(|previous| previous.lineage == slot.lineage)
            .map(UsePolicy::leak_holders),
        revocation_freshness,
    })
}

/// A veiled use (§7.11 "veiled uses"): the operator-provisioned executable the creator names by
/// digest, with its exact arguments, runs in a fresh T-CELL cell with the value where the form
/// puts it; each run releases one symbol of the declared alphabet, charged in full.
fn veiled_clause(index: usize, input: &rtk_api::dto::VeiledUseInput) -> Result<UseClause> {
    if !(2..=16).contains(&input.alphabet_bits) {
        return Err(Error::malformed("veiled alphabet"));
    }
    let (form, position) = match &input.form {
        rtk_api::dto::VeiledForm::Env { name } => (ContainedForm::Env, name.clone()),
        rtk_api::dto::VeiledForm::File { path } => (ContainedForm::File, path.clone()),
        rtk_api::dto::VeiledForm::Stdin {} => (ContainedForm::Stdin, String::new()),
    };
    Ok(UseClause {
        name: format!("veiled-{index}"),
        form: UseForm::VeiledAt { form, position },
        destination: Destination::Executable {
            digest: input.executable_digest,
            arguments: input.arguments.clone(),
        },
        class: UseClass::Veiled,
        parameters: BTreeMap::new(),
        effect: EffectClass::E1,
        charged: true,
        response_alphabet: Charge::bits(u32::from(input.alphabet_bits)).map_err(domain)?,
        rate: None,
        twin: None,
    })
}

/// Where the network file of the custodian that `endpoint` uses is: its installation's directory.
pub(crate) async fn network_directory(
    context: &DispatchContext,
    endpoint: &crate::endpoint::EndpointRuntime,
) -> std::path::PathBuf {
    match context.agents.installation_of(endpoint).await {
        Some(owner) => owner.state_directory().to_owned(),
        None => context.state_dir.clone(),
    }
}

/// The origin a use sends to. A webhook's verdict is given where the key is, and nothing is sent.
pub(crate) fn sent_to(clause: &UseClause) -> Option<&str> {
    match &clause.destination {
        Destination::Origin { origin, .. } if !clause.name.starts_with("bound:webhook-verify:") => {
            Some(origin)
        }
        _ => None,
    }
}

/// A bound use of an adapter built into this binary (§7.11 "Bound uses"): its operation, effect
/// and typed grammar come from the adapter's schema, and the creator only narrows parameters.
/// It starts as reveal-equivalent, which [`classed`] raises where the custodian has a review of
/// the adapter recorded (§25 E1). A paired read needs a review of its own.
fn bound_clause(
    input: &rtk_api::dto::BoundUseInput,
    charged: bool,
    generation: Option<Generation>,
) -> Result<UseClause> {
    use rtk_custodian::adapter::{AdapterKind, ParamType};
    let outside = || {
        Error::refused(
            Outcome::SecretUseDenied {
                reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
            },
            "bound use grammar",
        )
    };
    let manifest = rtk_custodian::adapter::built(&input.adapter).ok_or_else(|| {
        Error::refused(
            Outcome::CapabilityAbsent,
            "the bound-use adapter is not built",
        )
    })?;
    let operation = manifest
        .operation(&input.operation)
        .map_err(|_| outside())?;
    let twin = if let Some(handle) = input.twin {
        let absent = || {
            Error::refused(
                Outcome::CapabilityAbsent,
                "twin gating requires independent review and threshold release acceptance for this build",
            )
        };
        let Some(rtk_api::dto::SecretDestination::Origin { origin, .. }) = &input.destination
        else {
            return Err(absent());
        };
        if !rtk_custodian::adapter::twin_review::available(manifest.id, operation.name, origin)
            || charged
        {
            return Err(absent());
        }
        Some(rtk_custodian::ingest::version_id(
            handle,
            generation.ok_or_else(absent)?,
        ))
    } else {
        None
    };
    // The pin is a policy constraint on the destination. It never becomes
    // an operation parameter the caller could choose at secret.use.
    let shared = manifest.id == "shlink"
        && matches!(input.parameters.get("hosting"),
        Some(rtk_api::dto::SecretParameterRule::Enumeration {values})
        if values.len() == 1 && values.iter().any(|mode| mode == "shared-operator"));
    // No authority vouches for the key of an SSH server, so the policy names it (§7.11).
    let pinned = shared || manifest.id == "ssh";
    if manifest.id == "ssh" && !input.parameters.contains_key("identity_pin") {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "an SSH use names its server's key: `identity_pin`, the SHA-256 of the public key in lower-case hexadecimal",
        ));
    }
    let mut identity_pin = [0; 32];
    if pinned {
        let Some(rtk_api::dto::SecretParameterRule::Enumeration { values }) =
            input.parameters.get("identity_pin")
        else {
            return Err(outside());
        };
        let pin = values
            .first()
            .filter(|p| values.len() == 1 && p.len() == 64)
            .ok_or_else(outside)?;
        identity_pin = data_encoding::HEXLOWER
            .decode(pin.as_bytes())
            .map_err(|_| outside())?
            .try_into()
            .map_err(|_| outside())?;
        if identity_pin == [0; 32] {
            return Err(outside());
        }
    }
    if input.parameters.keys().any(|name| {
        !(pinned && name == "identity_pin" || operation.params.iter().any(|spec| spec.name == name))
    }) {
        return Err(outside());
    }
    // A person decides about each token a cloud provider issues with this key, and what they read
    // names the account and the scope: the policy leaves no choice between two of either. The
    // custodian answers with nothing but how the issuance went, which it charges.
    let issues = manifest.id == "assertion-exchange";
    let charged = charged || issues;
    if issues
        && input.parameters.values().any(|rule| {
            !matches!(rule, rtk_api::dto::SecretParameterRule::Enumeration { values } if values.len() == 1)
        })
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a key that issues tokens names one account and one scope: put the key once for each",
        ));
    }
    let mut parameters = BTreeMap::new();
    for spec in operation.params {
        let given = input.parameters.get(spec.name);
        let rule = match (given, spec.ty) {
            (Some(rtk_api::dto::SecretParameterRule::Enumeration { values }), ty)
                if !values.is_empty()
                    && values.iter().all(|value| match ty {
                        ParamType::Text { max, .. } => value.len() as i64 <= max,
                        ParamType::Enum(allowed) => allowed.contains(&value.as_str()),
                        _ => false,
                    }) =>
            {
                ParameterRule::Enumeration(
                    values
                        .iter()
                        .map(|value| match (spec.name, value.as_str()) {
                            // Any certificate an authority issued for that very host.
                            ("gateway_pin", "public") => "0".repeat(64),
                            _ => value.clone(),
                        })
                        .collect(),
                )
            }
            _ if spec.fixed => return Err(outside()),
            (
                Some(rtk_api::dto::SecretParameterRule::Text { max_bytes }),
                ParamType::Text { max, .. },
            ) if i64::from(*max_bytes) <= max => ParameterRule::Text {
                max_bytes: *max_bytes,
            },
            (
                Some(rtk_api::dto::SecretParameterRule::Integer { min, max }),
                ParamType::Integer {
                    min: low,
                    max: high,
                },
            ) if low <= *min && max <= &high => ParameterRule::Integer {
                min: *min,
                max: *max,
            },
            (Some(rtk_api::dto::SecretParameterRule::Boolean {}), ParamType::Boolean)
            | (None, ParamType::Boolean) => ParameterRule::Boolean,
            (None, ParamType::Text { max, .. }) => ParameterRule::Text {
                max_bytes: u32::try_from(max).map_err(|_| outside())?,
            },
            (None, ParamType::Integer { min, max }) => ParameterRule::Integer { min, max },
            (None, ParamType::Enum(values)) => {
                ParameterRule::Enumeration(values.iter().map(|value| (*value).to_owned()).collect())
            }
            _ => return Err(outside()),
        };
        parameters.insert(spec.name.to_owned(), rule);
    }
    if operation.content_max.is_some() {
        parameters.insert(
            "content_sha256".to_owned(),
            ParameterRule::Text { max_bytes: 64 },
        );
    }
    // A network adapter sends only to the creator's exact origin; a key adapter's object goes
    // back to the executable the creator names.
    let destination = match (&input.destination, manifest.kind) {
        (
            Some(rtk_api::dto::SecretDestination::Origin {
                origin,
                method: None,
                path_prefix: None,
            }),
            kind,
        ) if matches!(kind, AdapterKind::Http | AdapterKind::Protocol)
            // An SSH key signs one session with the server it names.
            || manifest.id == "ssh"
            // A MAC goes nowhere but the sink its gate sends to, or the verdict it gives (§7.11
            // "Where the output goes"), and a signed assertion nowhere but the issuer.
            || operation.output == Some(rtk_secrets::custody::CryptoOutput::Mac)
            || issues =>
        {
            let target = rtk_net::Destination::parse(origin).map_err(domain)?;
            let platform = match parameters.get("platform") {
                Some(ParameterRule::Enumeration(values)) if values.len() == 1 => {
                    values.first().map(String::as_str)
                }
                _ => None,
            };
            let protocols =
                rtk_custodian::adapter::protocols(manifest.id, operation.name, platform);
            if !protocols.contains(&target.protocol()) {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Custodian,
                    "the secret's destination names another protocol than its use speaks",
                    port = target.port()
                );
                return Err(Error::malformed(
                    "a secret origin of its use's protocol: smtps or imaps for mail, ssh, postgresql, https otherwise",
                ));
            }
            if target.origin().as_str() != origin {
                return Err(Error::malformed("exact secret origin"));
            }
            Destination::Origin {
                origin: origin.clone(),
                identity_pin,
            }
        }
        (
            Some(rtk_api::dto::SecretDestination::Executable { digest, arguments }),
            kind,
            // A PIN goes to the device module with that digest.
        ) if matches!(kind, AdapterKind::Crypto | AdapterKind::Decrypt)
            || manifest.id == "pkcs11" =>
        {
            Destination::Executable {
                digest: *digest,
                arguments: arguments.clone(),
            }
        }
        _ => return Err(Error::malformed("bound use destination")),
    };
    let rate = input
        .rate
        .as_ref()
        .map(|rate| Rate {
            count: u64::from(rate.uses),
            per: rate.per,
        })
        .ok_or_else(|| {
            Error::refused(
                Outcome::BoundViolated {
                    parameter: rtk_types::Param::SecretUseRate,
                },
                "a reveal-equivalent use needs a rate",
            )
        })?;
    Ok(UseClause {
        name: format!("bound:{}:{}", manifest.id, operation.name),
        form: UseForm::Bound {
            adapter: manifest.id.to_owned(),
            operation: operation.name.to_owned(),
            domain: manifest.domain.to_owned(),
        },
        destination,
        class: UseClass::Mediated(if twin.is_some() {
            MraClass::Mra2
        } else {
            MraClass::Mra4
        }),
        parameters,
        effect: operation.effect,
        charged,
        response_alphabet: if charged {
            operation.charged_alphabet().map_err(domain)?
        } else {
            Charge::bits(1).map_err(domain)?
        },
        rate: Some(rate),
        twin,
    })
}

async fn explain(
    operation: OperationId,
    handle: rtk_types::SecretHandleId,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    // Check the endpoint and every managed peer before asking the child. This makes a missing or
    // restarted custodian fail closed; the endpoint never opens a custodian envelope itself.
    let endpoint = context.endpoint()?;
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    match custodian
        .gate(rtk_custodian::protocol::GateCall::Inventory {
            principal: endpoint.principal(),
            space: None,
        })
        .await?
    {
        rtk_custodian::protocol::GateAnswer::Inventory(handles)
            if handles.iter().any(|(entry, _)| entry.id() == handle) => {}
        rtk_custodian::protocol::GateAnswer::Inventory(_) => {
            if let Some(note) = crate::secret_ends::note(&context, &endpoint, handle)
                .await?
                .filter(|note| note.over)
            {
                return crate::api::reported(
                    operation,
                    Outcome::SecretUseDenied { reason: None },
                    None,
                    Some(&format!("{}. {}", note.text, rtk_types::SECRET_END_NOTICE)),
                );
            }
            // A secret this endpoint created and published that its custodian does not hold
            // yet (the first `rtk run` delivers it into a confined cell): its published handle.
            // One that is for others alone never comes to this custodian.
            if let Ok(record) = crate::secret_state::load(&context.state_dir, handle)
                && record.creator.principal == endpoint.principal()
                && let Some(payload) = &record.payload
            {
                let recipients = &record.policy.recipients;
                let shown = if recipients.is_empty()
                    || recipients
                        .iter()
                        .any(|recipient| recipient.principal == endpoint.principal())
                {
                    payload.handle.clone().without_budget_evidence()
                } else {
                    given_away(&payload.handle)
                };
                return crate::api::completed(
                    operation,
                    noted_view(
                        &context,
                        &endpoint,
                        &shown,
                        record.public.as_deref(),
                        Some(record.gift()?),
                    )
                    .await?,
                );
            }
            // One another device of this person's sent here waits for its first use the same way.
            if let Some(received) = crate::secret_state::load_received(&context.state_dir, handle)?
                && received.accepted
                && let Some(payload) = &received.payload
            {
                return crate::api::completed(
                    operation,
                    noted_view(
                        &context,
                        &endpoint,
                        &payload.handle.clone().without_budget_evidence(),
                        None,
                        None,
                    )
                    .await?,
                );
            }
            if let Some(gift) = endpoint
                .endpoint()
                .secret_awaiting_maker(handle)
                .await
                .map_err(domain)?
            {
                return crate::api::reported(
                    operation,
                    Outcome::PolicyInputStale,
                    None,
                    Some(&crate::secret_ends::awaits_maker(&gift)),
                );
            }
            if let Some(outcome) = endpoint
                .endpoint()
                .secret_delivery_notice(handle)
                .await
                .map_err(domain)?
            {
                let text = match &outcome {
                    Outcome::NotFound => {
                        "This gift arrived after your custodian changed keys. The giver can no longer deliver it. Ask the giver for a new gift."
                    }
                    Outcome::PolicyInputStale => {
                        "This gift arrived after your custodian changed keys. The giver has been asked to seal the same gift to the new key."
                    }
                    Outcome::SecretBudgetUnreachable => {
                        "The original space must sequence this budget. Ask the giver for a partitioned slice or delivery in the original space."
                    }
                    Outcome::DeclinedByRecipientPolicy => {
                        "Your consent policy declined this gift. Review who may send you secrets before asking the giver to try again."
                    }
                    Outcome::UnsupportedForRecipient => {
                        "This device cannot hold this gift. Choose a native device with a custodian separated from your agents."
                    }
                    _ => {
                        "This delivery ended. Ask the giver to check its policy and deadline before sharing again."
                    }
                };
                return crate::api::reported(operation, outcome, None, Some(text));
            }
            return crate::api::reported(operation, Outcome::NotFound, None, None);
        }
        rtk_custodian::protocol::GateAnswer::Refused(outcome) => {
            return crate::api::reported(operation, outcome, None, None);
        }
        _ => return Err(Error::malformed("custodian inventory reply")),
    }
    match custodian
        .gate(rtk_custodian::protocol::GateCall::Explain { handle })
        .await?
    {
        rtk_custodian::protocol::GateAnswer::Explained(explanation) => crate::api::completed(
            operation,
            held_view(
                &context,
                &endpoint,
                explanation.handle,
                explanation.policy.generation,
            )
            .await?,
        ),
        rtk_custodian::protocol::GateAnswer::Refused(outcome) => {
            crate::api::reported(operation, outcome, None, None)
        }
        _ => Err(Error::malformed("custodian handle reply")),
    }
}

/// `handle` as its creator sees it who gave every use of it to others (§7.11 "Budgets"): the uses that
/// are left are theirs, so none is counted here.
fn given_away(handle: &rtk_types::SecretHandle) -> rtk_types::SecretHandle {
    let mut labels = handle.labels().to_vec();
    labels.insert(0, "every use of it is for others, none for you".to_owned());
    rtk_types::SecretHandle::new(
        handle.id(),
        handle.display_name().to_owned(),
        handle.kind(),
        handle.uses().to_vec(),
        None,
        handle.expiry(),
        labels,
    )
}

/// Get and list may still see the generation in custody before the first use
/// of its replacement. Switch the displayed handle and public part together.
async fn held_view(
    context: &DispatchContext,
    endpoint: &crate::endpoint::EndpointRuntime,
    mut handle: rtk_types::SecretHandle,
    generation: Generation,
) -> Result<rtk_api::dto::SecretView> {
    let mut public = None;
    let mut published = None;
    if let Ok(record) = crate::secret_state::load(&context.state_dir, handle.id())
        && record.creator.principal == endpoint.principal()
    {
        if record.policy.generation == generation {
            public = record.public;
        } else if record.policy.generation > generation
            && let Some(payload) = &record.payload
        {
            published = Some(record.gift()?);
            handle = payload.handle.clone().without_budget_evidence();
            public = record.public;
        }
    }
    noted_view(context, endpoint, &handle, public.as_deref(), published).await
}

/// A handle as the API shows it: never a value, and for a generated key its public part.
fn view(
    public: Option<&[u8]>,
    handle: &rtk_types::SecretHandle,
) -> Result<rtk_api::dto::SecretView> {
    if public.is_some_and(|bytes| bytes.len() > 4096) {
        return Err(Error::malformed("secret public part"));
    }
    Ok(rtk_api::dto::SecretView {
        handle: rtk_api::dto::Rce::new(handle).map_err(|_| Error::malformed("secret handle"))?,
        public_key: public.map(|public| data_encoding::HEXLOWER.encode(public)),
    })
}

pub(super) async fn recovery_labels(
    context: &DispatchContext,
    gift: rtk_sdk::SecretGift,
) -> Result<Vec<String>> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    match peer(context)?
        .gate(GateCall::Recovery {
            handle: gift.handle,
            generation: gift.generation,
            creator: gift.creator,
        })
        .await?
    {
        GateAnswer::Recovery(_, labels) => Ok(labels),
        GateAnswer::Refused(_) => Ok(vec![
            "Recovery evidence unavailable at this custodian".into(),
        ]),
        _ => Err(Error::malformed("replacement summary")),
    }
}

/// [`view`], with what is known here of its end among the handle's labels.
async fn noted_view(
    context: &DispatchContext,
    endpoint: &crate::endpoint::EndpointRuntime,
    handle: &rtk_types::SecretHandle,
    public: Option<&[u8]>,
    published: Option<rtk_sdk::SecretGift>,
) -> Result<rtk_api::dto::SecretView> {
    let mut labels = handle.labels().to_vec();
    if let Some(note) = crate::secret_ends::note(context, endpoint, handle.id()).await? {
        labels.insert(0, note.text);
    }
    if let Some(gift) = published.filter(|g| g.generation.0 > 1) {
        labels.extend(recovery_labels(context, gift).await?);
    }
    // A published handle can precede its first delivery to a custodian.
    if !labels.iter().any(|l| l == rtk_types::SECRET_END_NOTICE) {
        labels.push(rtk_types::SECRET_END_NOTICE.to_owned());
    }
    view(
        public,
        &rtk_types::SecretHandle::new(
            handle.id(),
            handle.display_name().to_owned(),
            handle.kind(),
            handle.uses().to_vec(),
            handle.budget_remaining(),
            handle.expiry(),
            labels,
        ),
    )
}

fn peer(context: &DispatchContext) -> Result<&crate::custody::CustodianPeer> {
    context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))
}

/// Whether somebody else than its creator gets the secret of `policy`.
fn shared(policy: &UsePolicy) -> bool {
    policy
        .recipients
        .iter()
        .any(|recipient| recipient.principal != policy.creator)
}

/// How long the person confirming lets something live, as a date and as the time from the proposal.
fn lifetime(expires: rtk_types::Timestamp, from: rtk_types::Timestamp) -> String {
    let minutes = expires.saturating_since(from).as_millis() / 60_000;
    let (count, unit) = match minutes {
        0..120 => (minutes, "minutes"),
        120..2_880 => (minutes / 60, "hours"),
        _ => (minutes / 1_440, "days"),
    };
    format!("until {} (about {count} {unit})", expires.rfc3339())
}

/// The confirming device renders these typed fields after obtaining ProposalGet, together with
/// the controller grants it signed for the pass-through uses. It signs the custodian's
/// activation-and-grants digest of exactly what it showed, never requester-supplied prose.
pub fn render_activation(
    proposal: &rtk_proto::Proposal,
    grants: &[rtk_proto::Signed<rtk_secrets::policy::ControllerGrant>],
) -> Result<(String, rtk_proto::RenderedDigest)> {
    let (policy, created) = creation::activation_decision(&proposal.decision)?;
    if proposal.class != rtk_proto::CeremonyClass::SecretActivation
        || policy.creator != proposal.principal
    {
        return Err(Error::malformed("secret activation proposal"));
    }
    let mut text = match &created {
        None => format!(
            "Activate imported secret {} for principal {} {}. Importer already saw the value. Policy generation {}.\n",
            policy.handle,
            policy.creator,
            lifetime(policy.expires, proposal.created_at),
            policy.generation.0
        ),
        Some(created) => format!(
            "Activate secret {} ({:?}) for principal {} {}. {} Policy generation {}.\n",
            policy.handle,
            created.display_name,
            policy.creator,
            lifetime(policy.expires, proposal.created_at),
            created.creation.rendered(),
            policy.generation.0
        ),
    };
    for recipient in &policy.recipients {
        text.push_str(&format!(
            "Sealed to {} {}, device {}, custodian key {}.\n",
            if recipient.agent {
                "agent"
            } else {
                "principal"
            },
            recipient.principal,
            recipient
                .device
                .ok_or_else(|| Error::malformed("secret activation recipient device"))?,
            data_encoding::HEXLOWER.encode(&recipient.custodian.0)
        ));
    }
    text.push_str("If it is for another of your devices, compare the key with what `rtk custodian get` shows there.\n");
    text.push_str("This deadline includes the space's retention ceiling measured from proposal creation. A burn, revocation or shorter retention policy can end use sooner.\n");
    use std::fmt::Write;
    if policy.budget.carry.is_some() {
        text.push_str("Keep the previous use limits. Earlier uses and transfers still count.\n");
        if let Some(grown) = policy.budget.grown {
            let _ = writeln!(
                text,
                "The secret was first given {} uses. With this it may be used {} times in all, earlier uses included. Added on one signature since the last addition with two: {}.",
                grown.first,
                policy.budget.count.unwrap_or(0),
                grown.alone,
            );
            if grown.seconded != 0 {
                let _ = writeln!(
                    text,
                    "This adds {} uses, more than one signature is enough for. It needs a second one: another controller's of yours, or that of somebody who may share secrets in the space.",
                    grown.seconded
                );
            }
        }
    }
    let companion = created
        .as_ref()
        .and_then(|created| match &created.creation {
            creation::Creation::Exchange(target) => target.companion.as_deref(),
            _ => None,
        });
    for replacing in std::iter::once(&policy).chain(companion) {
        if !replacing.acknowledgments.accept_unevidenced_recovery {
            continue;
        }
        if companion.is_some() {
            let _ = writeln!(text, "For the credential {}:", replacing.handle);
        }
        let shown = replacing
            .acknowledgments
            .recovery
            .ok_or_else(|| Error::malformed("replacement recovery disclosure"))?;
        let probability = f64::from_bits(shown.probability_bits);
        if !(0.0..=1.0).contains(&probability) {
            return Err(Error::malformed("replacement recovery probability"));
        }
        let _ = writeln!(
            text,
            "Before replacement at the creating custodian: recovery sum {probability:e}, unevidenced live values {}. You are waiving the live value limit. The new key adds another term. Replacing a key does not revoke it at the issuer.",
            shown.live
        );
        if !shown.guarantee_available {
            text.push_str("Estimate only. The recovery guarantee is unavailable.\n");
        }
    }
    if let Some(relay) = &policy.relay {
        if policy.carry_key.is_some() {
            text.push_str("You are sealing directly to the final recipient. The delivery group sees your identity and device, the recipient device, the policy, deadline and signed updates about this gift. The original space ID and log position stay behind. Uses stop when your signed checks or the delivery feed go stale.\n");
        }
        let unit = if relay.maximum_depth == 1 {
            "hop"
        } else {
            "hops"
        };
        let _ = writeln!(
            text,
            "This secret may be passed on for up to {} {unit}. Allowed recipients follow.",
            relay.maximum_depth
        );
        for target in &relay.targets {
            match target {
                rtk_proto::RelayTarget::Principal(id) => {
                    let _ = writeln!(text, "Principal {id}");
                }
                rtk_proto::RelayTarget::Role { space, role } => {
                    let _ = writeln!(text, "Role {} in space {space}", role.escape_default());
                }
            }
        }
        if !relay.approvers.is_empty() {
            text.push_str("Each time, one of these has to approve it first.\n");
            for approver in &relay.approvers {
                let _ = writeln!(text, "Principal {approver}");
            }
        }
        if let Some(count) = policy.budget.count {
            let _ = writeln!(
                text,
                "The total allowance is {count}. Each transfer reduces the sender’s remaining allowance by the amount sent."
            );
        }
    }
    if let Some(readers) = rtk_secrets::labels::readable(policy.reveal) {
        let _ = writeln!(text, "{readers}");
    }
    if shared(&policy) || policy.relay.is_some() {
        let _ = writeln!(
            text,
            "Whoever else has it stops within {} minutes after you take it back on the device you share it from. A server that hides this from them on purpose can keep them going for up to {} hours. They also have to stop when that device was off for that long.",
            policy.revocation_freshness.as_millis() / 60_000,
            rtk_sdk::SECRET_WORD_LASTS.as_millis() / 3_600_000,
        );
    }
    for clause in &policy.uses {
        let _ = writeln!(
            text,
            "Use {:?} at {:?}: {:?}.",
            clause.name, clause.destination, clause.class
        );
        if let Some(said) = rtk_custodian::adapter::slack_sockets::said_of(clause) {
            let _ = writeln!(text, "For {:?}, {said}.", clause.name);
        }
        if let Some((authority, whose)) = rtk_custodian::adapter::authority_of(clause) {
            let _ = writeln!(
                text,
                "{:?} lets whoever may use it have {authority}, as {whose}.",
                clause.name
            );
        }
        if let Some(rate) = clause.rate {
            let custodians = policy.recipients.len();
            let _ = writeln!(
                text,
                "At most {} uses of {:?} in {} minutes at each custodian, {} at all {custodians} together.",
                rate.count,
                clause.name,
                rate.per.as_millis() as f64 / 60_000.0,
                rate.aggregate(custodians).map_err(domain)?.count,
            );
        }
        if clause.class == UseClass::Mediated(MraClass::Mra4) {
            text.push_str("Authorize pass-through only with the creator controller's signed grant: reveal-equivalent if your agent tries; scrubbing is advisory.\n");
        } else if policy.needed_grant(clause).is_some() {
            let _ = writeln!(
                text,
                "Use {:?} writes with this high-value secret itself. Authorize it only if you accept what the write may leave at its destination: {}.",
                clause.name,
                rtk_secrets::labels::WRITE_RESIDUAL,
            );
        }
    }
    for grant in grants {
        let grant = &grant.statement;
        let _ = writeln!(
            text,
            "Controller grant {:?} of use {:?} to principal {} at {:?} {}: {}.",
            grant.kind,
            grant.use_name,
            grant.recipient,
            grant.destination,
            lifetime(grant.expires, proposal.created_at),
            grant.acknowledgment
        );
    }
    text.push_str(
        &serde_json::to_string_pretty(&policy)
            .map_err(|_| Error::malformed("secret activation rendering"))?,
    );
    Ok((
        text,
        rtk_custodian::ingest::activation_grant_digest(&policy, grants),
    ))
}

pub(super) struct SecretProposal {
    pub principal: rtk_types::PrincipalId,
    pub space: rtk_types::SpaceId,
    handle: SecretHandleId,
    reveal: bool,
}

pub(super) fn find_proposal(
    state: &Path,
    proposal: rtk_types::ProposalId,
) -> Result<Option<SecretProposal>> {
    let matches =
        |d: &crate::secret_state::Disclosure| d.reveal.as_ref().is_some_and(|r| r.id == proposal);
    if let Some(record) = crate::secret_state::find(state, |r| {
        r.proposal.id == proposal || matches(&r.disclosure)
    })? {
        return Ok(Some(SecretProposal {
            principal: record.creator.principal,
            space: record.space,
            handle: record.policy.handle,
            reveal: matches(&record.disclosure),
        }));
    }
    for handle in crate::secret_state::received(state) {
        if let Some(record) = crate::secret_state::load_received(state, handle?)?
            && record.accepted
            && let Some(r) = record.disclosure.reveal.filter(|r| r.id == proposal)
        {
            return Ok(Some(SecretProposal {
                principal: r.principal,
                space: record.facts.space,
                handle: record.policy.handle,
                reveal: true,
            }));
        }
    }
    Ok(None)
}

pub(super) async fn ceremony(
    operation: OperationId,
    request: &Request,
    context: Arc<DispatchContext>,
) -> Result<Option<Value>> {
    match ceremony_inner(operation, request, context).await {
        Ok(reply) => Ok(reply),
        Err(error) => {
            let proposal = match request {
                Request::Confirm(input) if error.outcome() == Outcome::CeremonyRequired => {
                    Some(input.proposal)
                }
                _ => None,
            };
            crate::api::reported(operation, error.outcome(), proposal, error.reason()).map(Some)
        }
    }
}

async fn ceremony_inner(
    operation: OperationId,
    request: &Request,
    context: Arc<DispatchContext>,
) -> Result<Option<Value>> {
    let proposal = match request {
        Request::ProposalGet(input) => input.proposal,
        Request::Confirm(input) => input.proposal,
        _ => return Ok(None),
    };
    let Some(found) = find_proposal(&context.state_dir, proposal)? else {
        return Ok(None);
    };
    // One ceremony per secret at a time, across its custodian and broker calls; the record is
    // read again under that secret's lock, and other secrets and proposals never wait on it.
    let handle = found.handle;
    let _write = crate::secret_state::lock(handle).await;
    let endpoint = context.endpoint()?;
    if found.principal != endpoint.principal() {
        return Err(Error::refused(
            Outcome::NotVisible,
            "secret activation principal",
        ));
    }
    if let Some(frontend) = context.caller.and_then(|caller| caller.frontend) {
        frontend.require_space(
            endpoint
                .endpoint()
                .space_info(found.space)
                .await
                .map_err(domain)?
                .label,
        )?;
    }
    if found.reveal {
        require_native(&endpoint)?;
        let record = crate::secret_state::Usable::load(
            &context.state_dir,
            handle,
            endpoint.principal(),
            endpoint.endpoint(),
        )
        .await?;
        let Some(reveal) = record
            .disclosure
            .reveal
            .as_ref()
            .filter(|r| r.id == proposal)
        else {
            return Ok(None);
        };
        return match request {
            Request::Confirm(input) => confirm_reveal(operation, input, record, &context)
                .await
                .map(Some),
            _ => crate::api::completed(
                operation,
                rtk_api::dto::ProposalView {
                    proposal: rtk_api::dto::Rce::new(reveal)
                        .map_err(|_| Error::malformed("secret reveal proposal"))?,
                },
            )
            .map(Some),
        };
    }
    // The active record answers for its own proposals; a rotation's proposal is answered by
    // the rotation waiting beside it until that activates.
    let record = match crate::secret_state::load(&context.state_dir, handle) {
        Ok(record) if record.proposal.id == proposal => record,
        active => match crate::secret_state::load_rotation(&context.state_dir, handle)? {
            Some(rotation) if rotation.proposal.id == proposal => rotation,
            _ => active?,
        },
    };
    if record.proposal.id != proposal || record.creator.principal != endpoint.principal() {
        return Ok(None);
    }
    if record.spent_rotation {
        return Err(Error::refused(Outcome::NotFound, "settled rotation"));
    }
    if matches!(request, Request::ProposalGet(_)) {
        return crate::api::completed(
            operation,
            rtk_api::dto::ProposalView {
                proposal: rtk_api::dto::Rce::new(&record.proposal)
                    .map_err(|_| Error::malformed("secret activation proposal"))?,
            },
        )
        .map(Some);
    }
    let Request::Confirm(input) = request else {
        return Ok(None);
    };
    if record.policy.generation > Generation(1) {
        context.require_secret_owner().await?;
    }
    let Some(confirmation) = &input.confirmation else {
        return crate::api::reported(operation, Outcome::CeremonyRequired, Some(proposal), None)
            .map(Some);
    };
    let confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation> = confirmation
        .decode()
        .map_err(|_| Error::malformed("secret activation confirmation"))?;
    if input.secret_grants.len() > MAX_GRANTS {
        return Err(Error::malformed("secret controller grant bounds"));
    }
    let grants = input
        .secret_grants
        .iter()
        .map(|grant| {
            grant
                .decode()
                .map_err(|_| Error::malformed("secret controller grant"))
        })
        .collect::<Result<Vec<rtk_proto::Signed<rtk_secrets::policy::ControllerGrant>>>>()?;
    // Apply the same grant rule to confirmations submitted directly through the API.
    if matches!(
        confirmation.statement.channel,
        rtk_proto::CeremonyChannel::HardwareAuthenticator(_)
    ) && needs_a_grant(&record.proposal)?
    {
        return Err(Error::refused(Outcome::SeparationRequired, GRANT_DEVICE));
    }
    // Only an active, separately enrolled device of this principal may confirm, or their
    // security key where no agent reaches them. Any other confirmation of this device is
    // `separation-required`.
    let key = endpoint
        .endpoint()
        .secret_activating_device(confirmation.statement.clone())
        .await
        .map_err(domain)?;
    let confirmed = confirmation.verify(&key).map_err(domain)?;
    let now = endpoint.endpoint().now();
    if confirmed.proposal != proposal
        || confirmed.class != record.proposal.class
        || confirmed.decision != rtk_proto::CeremonyDecision::Confirm
        || confirmed.confirmed_at < record.proposal.created_at
        || confirmed.confirmed_at >= record.proposal.expiry
        || confirmed.confirmed_at > now
        || now >= record.proposal.expiry
    {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "secret activation binding",
        ));
    }
    // What was shown and signed: the activation and these exact grants. The channel was judged with
    // the key above.
    let (_, digest) = render_activation(&record.proposal, &grants)?;
    let separated = confirmed.rendered == digest;
    let controllers = endpoint.endpoint().controller_set().await.map_err(domain)?;
    let grantees = grantees(&record.policy);
    let created = creation::activation_decision(&record.proposal.decision)?.1;
    // The key a token is to be issued with, as it stands now.
    let issuing = match created.as_ref().map(|created| &created.creation) {
        Some(creation::Creation::Mint(target)) => {
            let key = crate::bound_use::usable(&context, target.key).await?;
            if key.policy.generation != target.generation
                || key.policy.clause(&target.clause.name).map_err(domain)? != &target.clause
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "the issuing key was replaced after this was proposed: put the secret again",
                ));
            }
            Some((key, target))
        }
        _ => None,
    };
    let mut issuers = std::collections::BTreeSet::new();
    let top_up = rtk_secrets::policy::ControllerGrant::top_up(&record.policy);
    let mut topping_up = std::collections::BTreeSet::new();
    let mut bound: BTreeMap<
        (String, rtk_types::PrincipalId),
        (
            rtk_custodian::protocol::GrantFacts,
            std::collections::BTreeSet<rtk_proto::ControllerKeyId>,
        ),
    > = BTreeMap::new();
    for grant in &grants {
        let key = controllers
            .keys()
            .iter()
            .find_map(|material| match material {
                rtk_proto::KeyMaterial::Ed25519(key) if grant.verify(key).is_ok() => Some(*key),
                _ => None,
            })
            .ok_or_else(|| Error::refused(Outcome::SignatureInvalid, "creator controller grant"))?;
        let facts = grant_facts(grant, key, separated, context.classes.controller);
        let verified = rtk_secrets::policy::VerifiedControllerGrant::verify(
            &facts.grant,
            &rtk_secrets::policy::ControllerEvidence {
                creator: endpoint.principal(),
                key: facts.key,
                human: facts.human,
                separation: facts.separation,
                user_verified: facts.user_verified,
                ceremony_completed: facts.ceremony_completed,
            },
            now,
        )
        .map_err(|error| Error::refused(error.outcome(), "creator controller grant evidence"))?;
        if let Some((held, target)) = &issuing
            && grant.statement.handle == target.key
        {
            if grant.statement.expires != record.proposal.expiry
                || !verified.permits(
                    rtk_secrets::policy::ControllerGrantKind::Issue,
                    &held.policy,
                    endpoint.principal(),
                    &target.clause,
                    now,
                )
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "controller grant to issue a token",
                ));
            }
            issuers.insert(rtk_proto::KeyMaterial::Ed25519(key).id().map_err(domain)?);
            continue;
        }
        if top_up.as_ref() == Some(&grant.statement) {
            topping_up.insert(rtk_proto::KeyMaterial::Ed25519(key).id().map_err(domain)?);
            continue;
        }
        let clause = record
            .policy
            .clause(&grant.statement.use_name)
            .map_err(domain)?;
        let recipient = grant.statement.recipient;
        if grant.statement.expires != record.policy.expires
            || !grantees.contains(&recipient)
            || !record
                .policy
                .needed_grant(clause)
                .is_some_and(|kind| verified.permits(kind, &record.policy, recipient, clause, now))
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "secret controller grant binding",
            ));
        }
        let entry = bound
            .entry((clause.name.clone(), recipient))
            .or_insert_with(|| (facts, Default::default()));
        if entry.0.grant.statement != grant.statement {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "controller grants disagree",
            ));
        }
        entry
            .1
            .insert(rtk_proto::KeyMaterial::Ed25519(key).id().map_err(domain)?);
    }
    if !separated {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "secret activation binding",
        ));
    }
    let grants_by_use = bound;
    if grants_by_use
        .values()
        .map(|(_, keys)| keys)
        .chain(issuing.is_some().then_some(&issuers))
        .any(|keys| keys.len() < usize::from(controllers.use_threshold()))
    {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "controller grant threshold",
        ));
    }
    if record.policy.uses.iter().any(|clause| {
        record.policy.needed_grant(clause).is_some()
            && record.policy.recipients.iter().any(|recipient| {
                !grants_by_use.contains_key(&(clause.name.clone(), recipient.principal))
            })
    }) {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "a controller's grant is required for each use that needs one",
        ));
    }
    if record.payload.is_some() || record.outbox.is_some() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "activation already completed",
        ));
    }
    crate::secret_ends::require_givable(&context, &endpoint, &record).await?;
    if top_up.is_some()
        && topping_up.len() < 2
        && second_top_up(&endpoint, &record.policy, &record.proposal, record.space).await?
            == rtk_sdk::SecretApproval::Asked
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this many more uses need a second signature. Whoever may share secrets in the space was asked: send the same confirmation again once one of them approved",
        ));
    }
    endpoint
        .endpoint()
        .secret_burn(record.space, record.policy.expires)
        .await
        .map_err(domain)?;
    let activation = Activation {
        confirmation: confirmation.clone(),
        signed: grants.clone(),
        verified: grants_by_use
            .into_values()
            .map(|(grant, _)| grant)
            .collect(),
    };
    let answer = match created {
        // An import becomes usable only through the custodian's own check of this ceremony.
        None => {
            let custodian = peer(&context)?;
            let (evidence, _) = recipients::activation_evidence(
                &endpoint,
                custodian,
                &record,
                confirmation.statement.device,
            )
            .await?;
            custodian
                .activate(
                    record.creator.clone(),
                    record.policy.handle,
                    confirmation,
                    key,
                    grants,
                    evidence,
                )
                .await?
        }
        Some(decision) => creation::create(&record, decision, &context, Some(&activation)).await?,
    };
    let (record, message) = install(&context, &endpoint, record, answer, Some(activation)).await?;
    crate::api::completed(
        operation,
        rtk_api::dto::Committed {
            generation: record.policy.generation,
            seq: message.seq,
        },
    )
    .map(Some)
}

/// Install a created or activated generation as the secret's active record and publish its
/// `secret` message to the space (§7.11): from then on the handle shows that generation's
/// public part, and an activated rotation replaces the generation before it.
async fn install(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<crate::endpoint::EndpointRuntime>,
    mut record: crate::secret_state::Record,
    answer: rtk_custodian::protocol::IngestAnswer,
    activation: Option<Activation>,
) -> Result<(crate::secret_state::Record, rtk_types::MessageRef)> {
    let mut payload = match answer {
        rtk_custodian::protocol::IngestAnswer::Sealed {
            payload, public, ..
        } => {
            record.public = public;
            payload
        }
        // A ceremony refusal keeps its proposal ID: the ceremony wrapper attaches it.
        rtk_custodian::protocol::IngestAnswer::Refused(outcome) => {
            return Err(Error::refused(outcome, "custodian activation"));
        }
        _ => return Err(Error::malformed("secret activation reply")),
    };
    creation::prepare_receipts(&context.state_dir, &mut record)?;
    record.exchanging = None;
    record.grants = Vec::new();
    let publishes_grants = activation.as_ref().is_some_and(|a| !a.verified.is_empty());
    if let Some(Activation {
        confirmation,
        signed,
        verified,
    }) = activation
    {
        record.grants = verified
            .iter()
            .filter(|facts| facts.grant.statement.recipient == endpoint.principal())
            .cloned()
            .collect();
        // Every recipient's custodian checks the same confirmation, over the same grants.
        let mut bundle = rtk_custodian::PolicyBundle::decode(&payload.policy).map_err(domain)?;
        bundle.activation = Some(confirmation.clone());
        bundle.grants = signed;
        payload.policy = bundle.encode().map_err(domain)?;
        if !verified.is_empty() {
            use rtk_custodian::protocol::{GateAnswer, GateCall};
            // The creator records the activation even for a generation it
            // gives away entirely. No cell or recipient use is required.
            match peer(context)?
                .gate(GateCall::ActivatedGrants {
                    space: record.space,
                    policy: Box::new(record.policy.clone()),
                    grants: verified,
                })
                .await?
            {
                GateAnswer::Done => {}
                GateAnswer::Refused(outcome) => {
                    return Err(Error::refused(outcome, "activation ledger"));
                }
                _ => return Err(Error::malformed("activation ledger")),
            }
            payload.handle = bundle.with_grant_labels(payload.handle);
        }
        record.activation = Some(confirmation);
    }
    // Every member reads from it whose secret and which generation this is.
    payload.authority = record.authority.clone();
    record.payload = Some(payload);
    rtk_env::failpoint!("secret.before_install")
        .map_err(|_| Error::refused(Outcome::Failed, "secret installation"))?;
    // An activated rotation becomes the active record (§7.11 "rotate").
    crate::secret_state::save(&context.state_dir, &record)?;
    crate::secret_state::finish_rotation(&context.state_dir, record.policy.handle)?;
    if !record.retire_exchanges.is_empty() {
        // The installed record owns the envelopes now. A lost acknowledgement
        // leaves its request there for the reconciler.
        if let Err(error) = creation::retire_installed(context, endpoint, &mut record).await {
            tracing::debug!(outcome = %error.outcome(), "exchange receipt deferred");
        }
    }
    if publishes_grants {
        // Ordered before the secret's send in the same outbox. The regular
        // reception loop also drains this duty on restart and reconnect.
        if let Err(error) = crate::secret_reception::drain_uses(endpoint, peer(context)?).await {
            tracing::warn!(outcome = %error.outcome(), "activation ledger waits");
        }
    }
    let message = crate::secret_ends::deliver(context, endpoint, &mut record).await?;
    Ok((record, message))
}

/// The second signature under the uses `policy` adds, from somebody else who may share secrets in
/// `space` (§7.11): spent on this proposal, or asked for.
async fn second_top_up(
    endpoint: &crate::endpoint::EndpointRuntime,
    policy: &UsePolicy,
    proposal: &rtk_proto::Proposal,
    space: rtk_types::SpaceId,
) -> Result<rtk_sdk::SecretApproval> {
    let grown = policy
        .budget
        .grown
        .ok_or_else(|| Error::malformed("added uses"))?;
    let ask = rtk_sdk::SecretTopUpAsk {
        handle: policy.handle,
        generation: policy.generation,
        creator: policy.creator,
        first: grown.first,
        added: grown.seconded,
        count: policy.budget.count.unwrap_or(0),
        proposal: proposal.id,
        expires: proposal.expiry,
    };
    if !endpoint
        .endpoint()
        .can_second_top_up(space, policy.creator)
        .await
        .map_err(domain)?
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this many more uses need a second signature, and only another controller of yours can give it: confirm with two of them, or put a new secret instead",
        ));
    }
    let client = endpoint.sequencer().await?;
    endpoint
        .endpoint()
        .secret_top_up_approval(&client, space, ask, relay::ACCEPTANCE)
        .await
        .map_err(domain)
}

/// Controller grants one activation carries: a use, for a recipient, from a key.
const MAX_GRANTS: usize = 256;

/// Whom the uses of a policy that need a grant are granted to at its activation (§25 D3: "each
/// grant of that write to an agent"; D4: "per (secret, agent, pinned destination)"): its recipients, and the principals it may be relayed to by name,
/// since no controller of the creator's takes part in a relay.
pub(crate) fn grantees(policy: &UsePolicy) -> std::collections::BTreeSet<rtk_types::PrincipalId> {
    let relayed = policy.relay.iter().flat_map(|relay| &relay.targets);
    policy
        .recipients
        .iter()
        .map(|recipient| recipient.principal)
        .chain(relayed.filter_map(|target| match target {
            rtk_proto::RelayTarget::Principal(principal) => Some(*principal),
            rtk_proto::RelayTarget::Role { .. } => None,
        }))
        .collect()
}

use rtk_sdk::secret_driver::grant_facts;

/// Revoke a secret this principal created, from any of its devices. This device stops first: from
/// then on it performs no use of the handle, and nothing that waits for its activation can be
/// activated, even if the space's journal later refuses or is out of reach. Its commit publishes
/// the end to every other device (§7.11), and only its position is reported as an end for
/// everybody.
// A creator may have no local ledger, and cannot rule out exposure elsewhere.
pub(super) const END_ADVICE: &str = "Revoking or burning cannot undo disclosure. If an agent could use it in containment, a destination echoed it, scrubbing matched it, it was readable, or you are unsure, rotate the credential at its source.";

async fn revoke(handle: SecretHandleId, context: Arc<DispatchContext>) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let write = crate::secret_state::lock(handle).await;
    let mut made_elsewhere = None;
    let (space, generation) = match crate::secret_state::load(&context.state_dir, handle) {
        Ok(record) => {
            if record.creator.principal != endpoint.principal()
                || record.policy.creator != endpoint.principal()
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "only whoever created a secret revokes it",
                ));
            }
            (record.space, record.policy.generation)
        }
        // Another device of this principal made it.
        Err(error) if error.outcome() == Outcome::NotFound => {
            let given = endpoint
                .endpoint()
                .secret_given(handle)
                .await
                .map_err(domain)?
                .ok_or(error)?;
            if given.gift.creator != endpoint.principal() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "only whoever created a secret revokes it",
                ));
            }
            made_elsewhere = Some(given.gift);
            (given.gift.space, given.gift.generation)
        }
        Err(error) => return Err(error),
    };
    let ending = crate::secret_ends::end(&context, space, handle, false).await?;
    let pending = match crate::secret_state::load_rotation(&context.state_dir, handle)? {
        Some(rotation) => rotation.exchanging,
        None if made_elsewhere.is_none() => {
            crate::secret_state::load(&context.state_dir, handle)?.exchanging
        }
        None => None,
    };
    // What follows waits for another device, and holds up nobody.
    drop(write);
    if let Err(error) = &ending.stopped {
        tracing::warn!(target: "rtk_service", %error, "this device's custodian was not told of a revocation");
    }
    let here = if ending.stopped.is_ok() {
        "It is stopped on this device."
    } else {
        "This daemon uses it no more, but its custodian could not be told yet."
    };
    let here = match &pending {
        Some(exchange) => format!(
            "{here} Exchange {} is still open. The daemon asks the issuer to close it where supported. Check the credential at the issuer and revoke it there if needed. Once none remains, settle any outstanding request as abandoned with rtk reconcile.",
            exchange.request
        ),
        None => here.to_owned(),
    };
    let here = format!("{here} {END_ADVICE}");
    // The device that made it vouches for it until it hears of this.
    let unconfirmed = match made_elsewhere {
        Some(gift) if ending.published.is_ok() => {
            let confirmed = crate::secret_ends::confirmed_by_maker(&endpoint, gift).await?;
            (!confirmed).then(|| crate::secret_ends::unconfirmed(&gift))
        }
        _ => None,
    };
    // Only what this device read itself shows that nobody of its principal is there: the server could
    // say so and hide the end.
    let outside = match endpoint.endpoint().space_info(space).await {
        Ok(info) => info.state == rtk_sdk::SpaceState::Removed,
        Err(error) => error.outcome() == Outcome::NotFound,
    };
    let (outcome, elsewhere) = match ending.published {
        Ok(crate::secret_state::Published::At(position))
            if ending.stopped.is_ok() && pending.is_none() =>
        {
            if let Some(unconfirmed) = unconfirmed {
                return crate::api::reported(
                    OperationId::SecretRevoke,
                    Outcome::DurablyQueued,
                    None,
                    Some(&format!(
                        "{here} The server says that the revocation is published. {unconfirmed}"
                    )),
                );
            }
            return crate::api::completed(
                OperationId::SecretRevoke,
                rtk_api::dto::SecretRevoked {
                    advice: END_ADVICE.into(),
                    generation,
                    seq: rtk_types::Seq(position),
                },
            );
        }
        Ok(crate::secret_state::Published::At(_)) => (
            Outcome::DurablyQueued,
            "The server recorded the revocation.",
        ),
        Ok(crate::secret_state::Published::NobodyThere) if outside => (
            Outcome::NotAdmitted,
            "None of your devices is in its space any more, which already ended it for everybody there.",
        ),
        Ok(crate::secret_state::Published::NobodyThere) => (
            Outcome::DurablyQueued,
            "The server did not publish it: it says that none of your devices is in its space any more, and this device knows nothing of that. This device says the end in the space itself.",
        ),
        Err(_) => (
            Outcome::DurablyQueued,
            "It is not published yet, so other devices can still use it; the daemon goes on publishing it. Ask again to see whether it is.",
        ),
    };
    crate::api::reported(
        OperationId::SecretRevoke,
        outcome,
        None,
        Some(&match unconfirmed {
            Some(unconfirmed) => format!("{here} {elsewhere} {unconfirmed}"),
            None => format!("{here} {elsewhere}"),
        }),
    )
}

/// The typed decision of a reveal proposal, rendered by the confirming device: the creator's
/// exact policy, the recipient, and the ephemeral key the confirming device generated.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RevealDecision {
    pub policy: UsePolicy,
    pub recipient: rtk_types::PrincipalId,
    pub reveal_key: rtk_crypto::X25519Public,
}

/// The confirming device's rendering of a reveal from the proposal's typed fields, and the
/// digest it signs: the custodian's reveal digest over the policy, recipient, this device, its
/// reveal key and the controller grants it signed (§20.1 "what is shown is what is signed").
pub fn render_reveal(
    proposal: &rtk_proto::Proposal,
    device: rtk_types::DeviceId,
    grants: &[rtk_proto::Signed<rtk_secrets::policy::ControllerGrant>],
) -> Result<(String, rtk_proto::RenderedDigest)> {
    let decision: RevealDecision = rtk_codec::from_slice(&proposal.decision)
        .map_err(|_| Error::malformed("secret reveal decision"))?;
    if proposal.class != rtk_proto::CeremonyClass::SecretReveal
        || decision.recipient != proposal.principal
    {
        return Err(Error::malformed("secret reveal proposal"));
    }
    use std::fmt::Write;
    let policy = &decision.policy;
    let mut text = format!(
        "Reveal secret {} (policy generation {}, reveal {:?}) to principal {} on device {}, sealed to its reveal key {}. Once shown, the value is readable (S3). {} Rotate the credential at its source afterwards.\n",
        policy.handle,
        policy.generation.0,
        policy.reveal,
        decision.recipient,
        device,
        data_encoding::HEXLOWER.encode(&decision.reveal_key.to_bytes()),
        rtk_secrets::labels::carry_assurance(rtk_secrets::custody::CarryMode::S3, false),
    );
    for grant in grants {
        let grant = &grant.statement;
        let _ = writeln!(
            text,
            "Controller grant {:?} of {:?} to principal {} {}: {}.",
            grant.kind,
            grant.use_name,
            grant.recipient,
            lifetime(grant.expires, proposal.created_at),
            grant.acknowledgment
        );
    }
    Ok((
        text,
        rtk_custodian::reveal::reveal_digest(
            policy,
            decision.recipient,
            device,
            &decision.reveal_key,
            grants,
        ),
    ))
}

pub(crate) const GRANT_DEVICE: &str = "this activation needs a controller's signed grant. Give the proposal to `rtkd device confirm` on another device of yours.";

/// A touch confirms the decision, but the controller grants signed by a second device
/// are separate statements (§7.11, §25 D4).
pub(crate) fn needs_a_grant(proposal: &rtk_proto::Proposal) -> Result<bool> {
    let (policy, created) = creation::activation_decision(&proposal.decision)?;
    Ok(matches!(
        created.map(|decision| decision.creation),
        Some(Creation::Mint(_))
    ) || rtk_secrets::policy::ControllerGrant::top_up(&policy).is_some()
        || policy
            .uses
            .iter()
            .any(|clause| policy.needed_grant(clause).is_some()))
}

/// `secret.reveal`: propose a reveal to the confirming device's key, or, once that device has
/// confirmed it, return the value sealed to that key. The endpoint never holds the value.
async fn reveal(
    input: rtk_api::dto::SecretRevealRequest,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let _write = crate::secret_state::lock(input.handle).await;
    crate::secret_state::require_not_ended(&context.state_dir, input.handle)?;
    let mut record = crate::secret_state::Usable::load(
        &context.state_dir,
        input.handle,
        endpoint.principal(),
        endpoint.endpoint(),
    )
    .await?;
    if record.policy.reveal == Reveal::Never {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "secret reveal policy",
        ));
    }
    // A reveal is to this principal, and only where the policy names it a recipient.
    if input.recipient != endpoint.principal()
        || !record
            .policy
            .recipients
            .iter()
            .any(|r| r.principal == input.recipient)
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "secret reveal recipient",
        ));
    }
    recipients::checkable(&endpoint, peer(&context)?).await?;
    let client = endpoint.sequencer().await?;
    client
        .refresh_secret_authority(record.space)
        .await
        .map_err(crate::secret_reception::feed_error)?;
    endpoint
        .endpoint()
        .secret_gate_state(record.space, "secret:use".into())
        .await
        .and_then(|state| state.require())
        .map_err(domain)?;
    let now = endpoint.endpoint().now();
    crate::secret_ends::require_standing(&endpoint, record.gift).await?;
    if now >= record.policy.expires {
        return Err(Error::refused(
            Outcome::SecretUseDenied { reason: None },
            "secret reveal is expired",
        ));
    }
    let reveal_key = rtk_crypto::X25519Public::from_bytes(input.reveal_key);
    let current = record.disclosure.reveal.clone().filter(|proposal| {
        proposal.expiry > now
            && rtk_codec::from_slice::<RevealDecision>(&proposal.decision).is_ok_and(|decision| {
                decision.reveal_key == reveal_key && decision.recipient == input.recipient
            })
    });
    let proposal = match current {
        Some(proposal) => proposal,
        None => {
            let held = record.disclosure.reveal.as_ref();
            // Another key in its place would undo what a person waits 72 hours for.
            if held.is_some_and(|held| held.expiry > now)
                && record.disclosure.revealed.is_none()
                && endpoint
                    .endpoint()
                    .reveal_waits(input.handle)
                    .await
                    .map_err(domain)?
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "a reveal of this secret already waits for objections or can be carried out: finish it, or object to it with `rtk controller object`",
                ));
            }
            let mut id = [0; 16];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut id);
            if record.disclosure.pending_ledger.is_some() {
                // The earlier reveal is not in the space's use ledger yet: finish that first.
                publish_reveal(
                    endpoint.endpoint(),
                    &client,
                    &context.state_dir,
                    &mut record,
                )
                .await?;
            }
            record.disclosure.revealed = None;
            record.disclosure.revealed_at = None;
            // Whoever holds one controller key can carry it out after the objection window (§12.9).
            let lasts = match record.policy.reveal {
                Reveal::Controller => endpoint.endpoint().settling_time().await.map_err(domain)?,
                _ => rtk_types::DurationMs::from_mins(15),
            };
            rtk_proto::Proposal {
                id: rtk_types::ProposalId::from_bytes(id),
                class: rtk_proto::CeremonyClass::SecretReveal,
                principal: endpoint.principal(),
                decision: rtk_codec::to_vec(&RevealDecision {
                    policy: record.policy.clone(),
                    recipient: input.recipient,
                    reveal_key,
                })
                .map_err(domain)?,
                created_at: now,
                expiry: record.policy.expires.min(now.saturating_add(lasts)),
            }
        }
    };
    record.disclosure.reveal = Some(proposal.clone());
    // A sealed value is handed back only once its reveal is in the space's use ledger.
    if record.disclosure.pending_ledger.is_some() {
        publish_reveal(
            endpoint.endpoint(),
            &client,
            &context.state_dir,
            &mut record,
        )
        .await?;
    }
    record.save_disclosure(&context.state_dir)?;
    crate::api::completed(
        OperationId::SecretReveal,
        rtk_api::dto::SecretRevealView {
            proposal: rtk_api::dto::Rce::new(&proposal)
                .map_err(|_| Error::malformed("secret reveal proposal"))?,
            sealed: record
                .disclosure
                .revealed
                .as_ref()
                .map(rtk_api::dto::Rce::new)
                .transpose()
                .map_err(|_| Error::malformed("sealed reveal"))?,
        },
    )
}

/// Complete a reveal with the confirming device's confirmation (§20.1): a separate, active
/// device of the recipient confirmed this exact reveal to its key, with the recipient
/// controller's reveal grant where the policy needs one. The custodian verifies the same
/// confirmation, decides under the creator's policy and returns only the value sealed to that
/// device's key, which is kept for `secret.reveal` to hand back. The reveal is recorded in the
/// space's use ledger.
async fn confirm_reveal(
    operation: OperationId,
    input: &rtk_api::dto::ConfirmRequest,
    mut record: crate::secret_state::Usable,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let Some(proposal) = record.disclosure.reveal.clone() else {
        return Err(Error::refused(Outcome::NotFound, "secret reveal proposal"));
    };
    let Some(confirmation) = &input.confirmation else {
        return crate::api::reported(
            operation,
            Outcome::CeremonyRequired,
            Some(proposal.id),
            None,
        );
    };
    let confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation> = confirmation
        .decode()
        .map_err(|_| Error::malformed("secret reveal confirmation"))?;
    if input.secret_grants.len() > rtk_custodian::reveal::MAX_REVEAL_GRANTS {
        return Err(Error::malformed("secret reveal grant bounds"));
    }
    let grants = input
        .secret_grants
        .iter()
        .map(|grant| {
            grant
                .decode()
                .map_err(|_| Error::malformed("secret reveal grant"))
        })
        .collect::<Result<Vec<rtk_proto::Signed<rtk_secrets::policy::ControllerGrant>>>>()?;
    let key = endpoint
        .endpoint()
        .secret_confirming_device(confirmation.statement.device)
        .await
        .map_err(domain)?;
    let confirmed = confirmation.verify(&key).map_err(domain)?;
    let now = endpoint.endpoint().now();
    if confirmed.proposal != proposal.id
        || confirmed.class != proposal.class
        || confirmed.decision != rtk_proto::CeremonyDecision::Confirm
        || confirmed.confirmed_at < proposal.created_at
        || confirmed.confirmed_at >= proposal.expiry
        || confirmed.confirmed_at > now
        || now >= proposal.expiry
    {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "secret reveal binding",
        ));
    }
    let decision: RevealDecision = rtk_codec::from_slice(&proposal.decision)
        .map_err(|_| Error::malformed("secret reveal decision"))?;
    let (_, digest) = render_reveal(&proposal, confirmed.device, &grants)?;
    if decision.recipient != endpoint.principal() || decision.policy != record.policy {
        return Err(Error::refused(Outcome::EpochStale, "reveal generation"));
    }
    let separated = confirmed.channel == rtk_proto::CeremonyChannel::SeparateDevice
        && confirmed.rendered == digest;
    // `reveal: controller` needs the reveal grant from distinct keys of the current controller
    // set, all over the one statement the device rendered.
    let controllers = endpoint.endpoint().controller_set().await.map_err(domain)?;
    let mut signers = std::collections::BTreeSet::new();
    let mut granted = Vec::with_capacity(grants.len());
    for signed in &grants {
        let key = controllers
            .keys()
            .iter()
            .find_map(|material| match material {
                rtk_proto::KeyMaterial::Ed25519(key) if signed.verify(key).is_ok() => Some(*key),
                _ => None,
            })
            .ok_or_else(|| {
                Error::refused(Outcome::SignatureInvalid, "recipient controller grant")
            })?;
        let facts = grant_facts(signed, key, separated, context.classes.controller);
        rtk_secrets::policy::VerifiedControllerGrant::verify(
            &facts.grant,
            &rtk_secrets::policy::ControllerEvidence {
                creator: record.policy.creator,
                key: facts.key,
                human: facts.human,
                separation: facts.separation,
                user_verified: facts.user_verified,
                ceremony_completed: facts.ceremony_completed,
            },
            now,
        )
        .map_err(|error| Error::refused(error.outcome(), "recipient controller grant evidence"))?;
        if signed.statement.kind != rtk_secrets::policy::ControllerGrantKind::Reveal
            || signed.statement != grants[0].statement
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "secret reveal grant binding",
            ));
        }
        if !signers.insert(rtk_proto::KeyMaterial::Ed25519(key).id().map_err(domain)?) {
            return Err(Error::malformed("secret reveal grant signers"));
        }
        granted.push(facts);
    }
    // A reveal is a high-risk controller statement (Appendix F1). It takes effect at once only
    // when rtk-identity's evaluator, the one threshold and window rule, counts its distinct
    // current controller keys as enough without a window. Fewer take effect once their statement
    // over exactly this reveal waited out the objection window in the principal's journal (§12.9).
    let waited = decision.policy.reveal == Reveal::Controller
        && !rtk_identity::effective_without_window(
            &controllers,
            &rtk_proto::ControllerStatementBody::Reveal {
                secret: record.policy.handle,
            },
            signers.len(),
        );
    if waited && signers.is_empty() {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "controller grant threshold",
        ));
    }
    if !separated {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "secret reveal binding",
        ));
    }
    let client = endpoint.sequencer().await?;
    if waited {
        unopposed(endpoint.endpoint(), &client, digest).await?;
    }
    if record.disclosure.revealed.is_some() {
        // The custodian revealed already. If a crash came before the use-ledger record reached
        // the space, this confirmation finishes that publication and nothing else.
        if record.disclosure.pending_ledger.is_none() {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "reveal already completed",
            ));
        }
        let seq = publish_reveal(
            endpoint.endpoint(),
            &client,
            &context.state_dir,
            &mut record,
        )
        .await?;
        return crate::api::completed(
            operation,
            rtk_api::dto::Committed {
                generation: record.policy.generation,
                seq,
            },
        );
    }
    client
        .refresh_secret_authority(record.space)
        .await
        .map_err(crate::secret_reception::feed_error)?;
    crate::secret_state::require_not_ended(&context.state_dir, record.policy.handle)?;
    crate::secret_ends::require_standing(&endpoint, record.gift).await?;
    let state = endpoint
        .endpoint()
        .secret_use_state(record.gift)
        .await
        .map_err(domain)?;
    let Some(payload) = record.payload.clone() else {
        return Err(Error::refused(
            Outcome::CeremonyRequired,
            "secret import activation",
        ));
    };
    // The reveal credential is held by the confirming device the value is sealed to.
    let holder = key.to_bytes();
    let token = record.credential(
        endpoint.policy_keys(false).await?.as_ref(),
        decision.recipient,
        holder,
        now,
        endpoint
            .endpoint()
            .security_bounds()
            .await
            .map_err(domain)?
            .longest_token(true),
    )?;
    let evidence = if peer(context)?.stands_apart() {
        let found = recipients::evidence(&endpoint, decision.recipient, confirmed.device).await?;
        // That custodian takes the end of the wait from the identity authority alone.
        let named = &found.named.statement;
        if waited && !named.settled.iter().any(|of| of.decision == digest.0) {
            return Err(Error::refused(
                Outcome::PolicyInputStale,
                "nobody objected to this reveal in time, but the identity authority has not told the custodian yet: repeat this command within the hour",
            ));
        }
        Some(Box::new(found))
    } else {
        None
    };
    let reveal =
        rtk_custodian::protocol::GateCall::Reveal(Box::new(rtk_custodian::protocol::RevealCall {
            handle: record.policy.handle,
            payload,
            accept: record.facts.clone(),
            recipient: decision.recipient,
            device: confirmed.device,
            reveal_key: decision.reveal_key,
            token,
            holder,
            facts: rtk_custodian::protocol::GateFacts {
                model_reservation: None,
                caller_is_agent: state.caller_is_agent,
                enforcement: context.classes.enforcement,
                authority_allowed: state.authority_allowed,
                approvals_satisfied: state.approvals_satisfied,
                andon_clear: state.andon_clear,
                revoked: [
                    state.revoked,
                    endpoint.revoked_among(record.sources.clone()).await?,
                ]
                .concat(),
                revocation_as_of: state.revocation_as_of,
                grant: None,
                confirmed: None,
            },
            grants: granted,
            confirmation: confirmation.clone(),
            device_key: key,
            evidence,
        }));
    let peer = peer(context)?;
    // S3 can first take custody inside Reveal, after checking the ceremony.
    // Only an explicit stale refusal permits carrying the page and trying again.
    let mut answer = peer.gate(reveal.clone()).await?;
    if matches!(
        answer,
        rtk_custodian::protocol::GateAnswer::Refused(Outcome::PolicyInputStale)
    ) {
        crate::secret_reception::carry_feed(
            &endpoint,
            peer,
            record.space,
            record.policy.handle,
            record.policy.carry_key.as_ref().map(|_| record.gift),
        )
        .await?;
        answer = peer.gate(reveal).await?;
    }
    let (envelope, ledger) = match answer {
        rtk_custodian::protocol::GateAnswer::Revealed { envelope, ledger } => (envelope, ledger),
        // A ceremony refusal keeps its proposal ID: the ceremony wrapper attaches it.
        rtk_custodian::protocol::GateAnswer::Refused(outcome) => {
            return Err(Error::refused(outcome, "custodian reveal"));
        }
        _ => return Err(Error::malformed("custodian reveal reply")),
    };
    // The sealed value and the obligation to publish its ledger record are saved together.
    record.disclosure.revealed = Some(envelope);
    record.disclosure.reveal_signers = signers.into_iter().collect();
    record.disclosure.pending_ledger = Some(ledger);
    record.save_disclosure(&context.state_dir)?;
    rtk_env::failpoint!("secret.reveal.before_publication")
        .map_err(|_| Error::refused(Outcome::Failed, "reveal publication"))?;
    let seq = publish_reveal(
        endpoint.endpoint(),
        &client,
        &context.state_dir,
        &mut record,
    )
    .await?;
    crate::api::completed(
        operation,
        rtk_api::dto::Committed {
            generation: record.policy.generation,
            seq,
        },
    )
}

/// Refuse a reveal that too few controller keys signed until the principal's devices had their
/// objection window for exactly it (§12.9).
async fn unopposed(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    digest: rtk_proto::RenderedDigest,
) -> Result<()> {
    use rtk_sdk::RevealStanding;
    match endpoint
        .reveal_standing(client, digest.0)
        .await
        .map_err(domain)?
    {
        RevealStanding::Settled => Ok(()),
        RevealStanding::Unasked => Err(Error::refused(
            Outcome::CeremonyRequired,
            "controller grant threshold",
        )),
        RevealStanding::Waits(until) => Err(Error::Explained {
            outcome: Outcome::CeremonyRequired,
            reason: format!(
                "any device of this principal can object to this reveal until {}: repeat this command after that",
                until.rfc3339()
            ),
        }),
        RevealStanding::Stopped => Err(Error::refused(
            Outcome::PolicyDenied,
            "a device objected to this reveal, or its controller key no longer counts",
        )),
    }
}

/// Publish a reveal's pending use-ledger record to the space and discharge the obligation.
async fn publish_reveal(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    state: &Path,
    record: &mut crate::secret_state::Usable,
) -> Result<rtk_types::Seq> {
    let Some(ledger) = record.disclosure.pending_ledger.clone() else {
        return record
            .disclosure
            .revealed_at
            .ok_or_else(|| Error::malformed("secret reveal publication"));
    };
    let seq = post_ledger(endpoint, client, record.space, &ledger).await?;
    if !record.disclosure.reveal_signers.is_empty() {
        rtk_sdk::secret_driver::published_reveal(
            endpoint,
            record.space,
            seq,
            record.policy.generation,
            &ledger,
            record.disclosure.reveal_signers.clone(),
        )
        .await
        .map_err(domain)?;
    }
    record.disclosure.pending_ledger = None;
    record.disclosure.reveal_signers.clear();
    record.disclosure.revealed_at = Some(seq);
    record.save_disclosure(state)?;
    Ok(seq)
}

/// Post a custodian-signed use-ledger record to the secret's space as the sealed control
/// message its creator and recipients read (§7.11 "use ledger"), once it is sequenced. The send
/// is keyed by the record, so resuming a publication never posts it twice.
pub(crate) async fn post_ledger(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    space: rtk_types::SpaceId,
    ledger: &rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
) -> Result<rtk_types::Seq> {
    let outbox = queue_ledger(endpoint, space, ledger).await?;
    client
        .wait_accepted(outbox, std::time::Duration::from_secs(30))
        .await
        .map_err(domain)
}
/// Leave a use-ledger record in the endpoint's durable outbox, for a use that decides nothing
/// outside: it reaches the space when the broker can be reached.
pub(crate) async fn queue_ledger(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    ledger: &rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
) -> Result<rtk_sdk::OutboxId> {
    rtk_sdk::secret_driver::queue_ledger(endpoint, space, ledger)
        .await
        .map_err(domain)
}
/// The same for a summary of uses that judged a signature and refused it.
#[cfg(all(any(unix, windows), feature = "notify"))]
pub(crate) async fn queue_rejections(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    readers: &std::collections::BTreeSet<rtk_types::PrincipalId>,
    uses: &impl serde::Serialize,
) -> Result<rtk_sdk::OutboxId> {
    let body = rtk_codec::to_vec(uses).map_err(domain)?;
    rtk_sdk::secret_driver::queue_record(
        endpoint,
        space,
        readers,
        "rtk.secret.uses-rejected/1",
        body,
    )
    .await
    .map_err(domain)
}
