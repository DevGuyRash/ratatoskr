use super::*;
use rtk_crypto::OsRng;
use rtk_custodian::{
    PolicyBundle,
    protocol::{CreatorContext, ValueSource},
};
use rtk_policy::CapabilityIssuer;
use rtk_proto::{CustodianRecipient, IngestOrigin, IngestRequest};
use rtk_secrets::{
    SliceId,
    budget::{BudgetMode, BudgetPolicy, Rate, SliceGrant},
    custody::CapabilityEvidence,
    ledger::Charge,
    policy::{
        Acknowledgments, ContainedForm, Destination, ParameterRule, PolicyCredential, Recipient,
        Reveal, UseClause, UseForm, UsePolicy,
    },
};
use rtk_types::{EffectClass, Generation, LineageId, MraClass, SecretHandleId, UseClass};
use std::{
    collections::BTreeMap, fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path,
};

/// Dispatch the secret family through the endpoint/custodian boundary.
///
/// Import preparation exchanges metadata only. The CLI uploads the value directly to the
/// custodian child, whose independent activation ceremony remains mandatory. A completed plan
/// is not an activated secret or permission to use it.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("secret operation mismatch"));
    }

    match request {
        Request::SecretGet(request) => {
            if operation != OperationId::SecretGet {
                return Err(Error::malformed("secret operation mismatch"));
            }
            explain(operation, request.handle, context).await
        }
        Request::SecretPut(input) => {
            let endpoint = context.endpoint()?;
            match prepare_put(input, endpoint, context).await {
                Ok(value) => Ok(value),
                Err(error) => {
                    crate::api::reported(operation, error.outcome(), None, error.context())
                }
            }
        }
        Request::SecretList(_)
        | Request::SecretUse(_)
        | Request::SecretRelay(_)
        | Request::SecretReserve(_)
        | Request::SecretPolicy(_)
        | Request::SecretRevoke(_)
        | Request::SecretReveal(_)
        | Request::Run(_) => {
            context.endpoint()?;
            let reason = match operation {
                OperationId::SecretPut => "secret ingest policy and creator handoff",
                OperationId::SecretList => "custodian handle inventory",
                OperationId::SecretUse => "secret gate passport and effect runner",
                OperationId::SecretRelay => "recipient custodian relay transport",
                OperationId::SecretReserve => "space sequencer spend register",
                OperationId::SecretPolicy => "controller policy ceremony",
                OperationId::SecretRevoke => "endpoint revocation journal",
                OperationId::SecretReveal => "separated ceremony channel",
                OperationId::Run => "custodian proxy lifecycle is not exposed by the managed peer",
                _ => return Err(Error::malformed("secret operation mismatch")),
            };
            unavailable(operation, reason)
        }
        _ => Err(Error::malformed("secret operation mismatch")),
    }
}

async fn prepare_put(
    input: rtk_api::dto::SecretPutRequest,
    endpoint: Arc<crate::endpoint::EndpointRuntime>,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let principal = endpoint.principal();
    endpoint
        .endpoint()
        .space_info(input.metadata.space)
        .await
        .map_err(domain)?;
    if input.metadata.origin != IngestOrigin::Import {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "secret import origin",
        ));
    }
    if input.metadata.recipients != [principal] {
        return Err(Error::refused(Outcome::NotAdmitted, "recipient custodian"));
    }
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    let info = custodian.describe().await?;
    let policy = policy_from_input(
        &input.metadata,
        principal,
        info.identity.custodian_key.into(),
        endpoint
            .endpoint()
            .identity()
            .await
            .map_err(domain)?
            .credential
            .statement
            .kind
            == rtk_proto::PrincipalKind::Agent,
        endpoint.endpoint().now(),
    )?;
    let mut issuer_seed = zeroize::Zeroizing::new([0u8; 32]);
    rand_core::RngCore::try_fill_bytes(&mut OsRng, &mut *issuer_seed)
        .map_err(|_| Error::refused(Outcome::Failed, "policy entropy"))?;
    let issuer = CapabilityIssuer::from_bytes(&issuer_seed);
    let root = issuer.root().map_err(domain)?;
    let mut holder = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut holder);
    let credential = PolicyCredential::mint(
        policy.clone(),
        &issuer,
        holder,
        endpoint.endpoint().now(),
        policy.expires,
        &mut OsRng,
    )
    .map_err(domain)?;
    let bundle = PolicyBundle {
        policy,
        root: None,
        relays: Vec::new(),
        token: credential.token().to_bytes(),
        grant: None,
    }
    .encode()
    .map_err(domain)?;
    let request = IngestRequest {
        space: input.metadata.space,
        display_name: input.metadata.display_name,
        kind: input.metadata.kind,
        origin: IngestOrigin::Import,
        declared_entropy_bits: input.metadata.declared_entropy_bits,
        policy: bundle,
        recipients: vec![CustodianRecipient {
            principal,
            device: endpoint.device(),
            custodian_key: info.identity.custodian_key,
        }],
        value_len: input.metadata.value_len,
    };
    let creator = CreatorContext {
        principal,
        root,
        source: ValueSource::Stdin,
        unconfined_same_user_agent: context.classes.enforcement == rtk_types::EnforcementClass::X0,
    };
    let connection = custodian.http_creator(principal).await?;
    let import = crate::ingest_http::HttpImport { creator, request };
    let plan = prepare_import(connection.socket(), connection.token(), &import).await?;
    let token_path = connection.socket().with_extension("token");
    let mut token_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&token_path)?;
    token_file.write_all(
        connection
            .token()
            .authorization_header()
            .as_str()
            .as_bytes(),
    )?;
    token_file.sync_all()?;
    let plan = rtk_api::dto::SecretIngestPlan {
        custodian_socket: connection.socket().to_string_lossy().into_owned(),
        request: plan.request,
        proposal: None,
    };
    crate::api::completed(OperationId::SecretPut, plan)
}

async fn prepare_import(
    socket: &Path,
    token: &rtk_ipc::ClientToken,
    import: &crate::ingest_http::HttpImport,
) -> Result<crate::ingest_http::HttpImportPlan> {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    let stream = tokio::net::UnixStream::connect(socket).await?;
    let peer = rtk_ipc::peer_credentials(&stream)?;
    if peer.uid != nix::unistd::geteuid().as_raw() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "custodian creator peer",
        ));
    }
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Error::refused(Outcome::TargetUnavailable, "custodian import channel"))?;
    let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let body =
        serde_json::to_vec(import).map_err(|_| Error::malformed("secret import metadata"))?;
    let request = Request::builder()
        .method("POST")
        .uri("/v1/imports")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(
            http::header::AUTHORIZATION,
            token.authorization_header().as_str(),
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

fn policy_from_input(
    input: &rtk_api::dto::SecretMetadataInput,
    principal: rtk_types::PrincipalId,
    custodian: rtk_secrets::CustodianId,
    agent: bool,
    now: rtk_types::Timestamp,
) -> Result<UsePolicy> {
    if !input.policy.bound_uses.is_empty()
        || !input.policy.veiled_uses.is_empty()
        || input.policy.adapter_domain.is_some()
        || input.policy.q_l.is_some()
    {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "secret policy form is not assembled",
        ));
    }
    let mut handle_bytes = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut handle_bytes);
    let handle = SecretHandleId::from_bytes(handle_bytes);
    let mut lineage_bytes = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut lineage_bytes);
    let mut uses = Vec::new();
    for (index, contained) in input.policy.contained_uses.iter().enumerate() {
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
            parameters: BTreeMap::<String, ParameterRule>::new(),
            effect: EffectClass::E3,
            charged: false,
            response_alphabet: Charge::bits(1).map_err(domain)?,
            rate: Some(rate),
            twin: None,
        });
    }
    if uses.is_empty()
        || !input.policy.bound_uses.is_empty()
        || !input.policy.veiled_uses.is_empty()
    {
        return Err(Error::refused(Outcome::Malformed, "secret policy form"));
    }
    let recipients = vec![Recipient {
        principal,
        agent,
        custodian,
    }];
    let budget = match &input.policy.budget {
        rtk_api::dto::SecretBudgetInput::None {} => BudgetPolicy {
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
            carry: None,
        },
        rtk_api::dto::SecretBudgetInput::Sequenced { uses } => BudgetPolicy {
            mode: BudgetMode::Sequenced,
            count: Some(*uses),
            slices: Vec::new(),
            carry: None,
        },
        rtk_api::dto::SecretBudgetInput::Partitioned { uses, slices } => BudgetPolicy {
            mode: BudgetMode::Partitioned,
            count: Some(*uses),
            slices: slices
                .iter()
                .enumerate()
                .map(|(index, slice)| {
                    if slice.recipient != principal {
                        return Err(Error::refused(
                            Outcome::NotAdmitted,
                            "slice recipient custodian",
                        ));
                    }
                    let mut id = [0u8; 16];
                    id[..8].copy_from_slice(&(index as u64).to_be_bytes());
                    id[8..].copy_from_slice(&handle.as_bytes()[..8]);
                    Ok(SliceGrant {
                        id: SliceId(id),
                        custodian,
                        size: slice.size,
                    })
                })
                .collect::<Result<_>>()?,
            carry: None,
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
    let policy = UsePolicy {
        handle,
        lineage: LineageId::from_bytes(lineage_bytes),
        creator: principal,
        generation: Generation(1),
        evidence: CapabilityEvidence {
            kind: input.kind,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: input.creator_declares_minting,
            production: input.production,
        },
        recipients,
        uses,
        relay: (!input.policy.relay_to.is_empty()).then(|| rtk_secrets::policy::RelayPolicy {
            targets: input.policy.relay_to.clone(),
            maximum_depth: input.policy.max_relay_depth,
        }),
        depth: 0,
        budget,
        expires: input.policy.expiry,
        reveal,
        acknowledgments,
        high_value: input.policy.high_value,
        require_charged: input.policy.require_charged,
        require_attested: input.policy.require_attested,
        revocation_freshness: rtk_types::defaults::REVOCATION_FEED_FRESHNESS,
    };
    policy.validate(now).map_err(domain)?;
    Ok(policy)
}

async fn explain(
    operation: OperationId,
    handle: rtk_types::SecretHandleId,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    // Check the endpoint and every managed peer before asking the child. This makes a missing or
    // restarted custodian fail closed; the endpoint never opens a custodian envelope itself.
    context.endpoint()?;
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    match custodian
        .gate(rtk_custodian::protocol::GateCall::Explain { handle })
        .await?
    {
        rtk_custodian::protocol::GateAnswer::Explained(explanation) => crate::api::completed(
            operation,
            rtk_api::dto::SecretView {
                handle: rtk_api::dto::Rce::new(&explanation.handle)
                    .map_err(|_| Error::malformed("secret handle"))?,
            },
        ),
        rtk_custodian::protocol::GateAnswer::Refused(outcome) => {
            crate::api::reported(operation, outcome, None, None)
        }
        _ => Err(Error::malformed("custodian handle reply")),
    }
}
