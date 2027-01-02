//! What the operator may ask of a running gateway (PRD §17.4). The requests arrive from the
//! daemon that started it over inherited pipes, or on the gateway's private local socket
//! ([`crate::control`]). Neither is ever exposed on the delegates' HTTP listener.
use crate::classification::{Assistant, ExaminationRecord};
use crate::{DelegateRegistration, DelegateService, Error, Gateway, Result, launch::GatewayConfig};
use rtk_sdk::services::{
    api::{OperationId, Request, dto},
    crypto::{self, rand_core::RngCore},
    ipc, labels, policy,
    proto::DerivativeValue,
    types::{
        DelegateClass, HasOutcome, Outcome, PrincipalId, ProposalId, RequestId, SpaceId, Timestamp,
    },
};
use std::{collections::BTreeSet, path::Path, sync::Arc};

const LIMIT: usize = dto::MAX_JSON_BYTES;
/// Below the daemon's own limit for a management call.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(45);

pub(crate) struct Parent {
    #[cfg(unix)]
    input: tokio::net::unix::pipe::Receiver,
    #[cfg(windows)]
    input: tokio::io::Stdin,
    #[cfg(unix)]
    output: tokio::net::unix::pipe::Sender,
    #[cfg(windows)]
    output: tokio::io::Stdout,
    pub start: dto::GatewayRequest,
    pub started: bool,
    pub stopped: bool,
}

impl Parent {
    pub async fn open() -> Result<Self> {
        #[cfg(windows)]
        let (mut input, output) = {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() || std::io::stdout().is_terminal() {
                return Err(Outcome::PolicyDenied.into());
            }
            (tokio::io::stdin(), tokio::io::stdout())
        };
        #[cfg(unix)]
        let mut input = tokio::net::unix::pipe::OpenOptions::new()
            .open_receiver("/dev/stdin")
            .map_err(|_| Error::from(Outcome::TargetUnavailable))?;
        #[cfg(unix)]
        let output = tokio::net::unix::pipe::OpenOptions::new()
            .open_sender("/dev/stdout")
            .map_err(|_| Error::from(Outcome::TargetUnavailable))?;
        let (_, bytes) = ipc::read_call(&mut input, LIMIT)
            .await
            .map_err(|e| Error::from(e.outcome()))?;
        let Request::GatewayStart(start) =
            Request::from_json(&bytes).map_err(|e| Error::from(e.outcome()))?
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        Ok(Self {
            input,
            output,
            start,
            started: false,
            stopped: false,
        })
    }

    pub async fn send(
        &mut self,
        operation: OperationId,
        result: Result<serde_json::Value>,
    ) -> Result<()> {
        let bytes = answer(operation, result)?;
        ipc::write_frame(&mut self.output, &bytes, LIMIT)
            .await
            .map_err(|e| Error::from(e.outcome()))?;
        #[cfg(windows)]
        tokio::io::AsyncWriteExt::flush(&mut self.output)
            .await
            .map_err(|_| Error::from(Outcome::Failed))?;
        Ok(())
    }

    pub async fn serve(&mut self, gateway: &Arc<Gateway>, config: &GatewayConfig) -> Result<()> {
        loop {
            let (diagnostics, bytes) = match ipc::read_call(&mut self.input, LIMIT).await {
                Ok(bytes) => bytes,
                Err(ipc::IpcError::UnexpectedEof) => return Ok(()),
                Err(error) => return Err(Error::from(error.outcome())),
            };
            let request = Request::from_json(&bytes).map_err(|e| Error::from(e.outcome()))?;
            let operation = request.operation();
            let result = match request {
                Request::GatewayStart(input) if input == self.start => view(gateway).await,
                Request::GatewayStop(_) => {
                    self.stopped = true;
                    return Ok(());
                }
                request => {
                    diagnostics
                        .operation(operation as usize)
                        .scope(rtk_sdk::services::env::log::observe(
                            rtk_sdk::services::env::log::Step::Gateway,
                            None,
                            manage(gateway, config, request),
                        ))
                        .await
                }
            };
            self.send(operation, result).await?;
        }
    }
}

/// The answer to `operation`, held to the operation's published contract.
pub(crate) fn answer(operation: OperationId, result: Result<serde_json::Value>) -> Result<Vec<u8>> {
    let value = crate::server::operation_response(operation, result);
    let bytes = serde_json::to_vec(&value).map_err(|_| Error::from(Outcome::Malformed))?;
    operation
        .spec()
        .validate_response(&bytes)
        .map_err(|e| Error::from(e.outcome()))?;
    Ok(bytes)
}

/// One request of the operator to the running gateway. It ends in time for a caller that waits
/// less than a minute: a broker that does not answer must not cost anybody the gateway. What a
/// request ended here had not finished yet is not done: no credential is handed out.
pub(crate) async fn manage(
    gateway: &Gateway,
    config: &GatewayConfig,
    request: Request,
) -> Result<serde_json::Value> {
    tokio::time::timeout(DEADLINE, carry_out(gateway, config, request))
        .await
        .unwrap_or_else(|_| {
            Err(Error::new(
                Outcome::TargetUnavailable,
                "the broker did not answer in time",
            ))
        })
}

async fn carry_out(
    gateway: &Gateway,
    config: &GatewayConfig,
    request: Request,
) -> Result<serde_json::Value> {
    match request {
        Request::GatewayStatus(_) => view(gateway).await,
        Request::GatewayExamine(input) => examine(gateway, config, input).await,
        Request::DelegateCreate(input) => create(gateway, &config.state, input).await,
        Request::DelegateRevoke(input) => revoke(gateway, input.principal).await,
        Request::Join(input) => join(gateway, input).await,
        Request::RequestGet(input) => joining(gateway, input).await,
        Request::SpaceLeave(input) => leave(gateway, input.space).await,
        _ => Err(Outcome::PolicyDenied.into()),
    }
}

/// Leave a space: another member has to carry it out, and asked again after that it is done.
async fn leave(gateway: &Gateway, space: SpaceId) -> Result<serde_json::Value> {
    if let Some(departure) = departed(gateway, space).await? {
        return Ok(departure);
    }
    if let Err(refusal) = gateway.endpoint.request_space_leave(space).await {
        // The other member's removal may have come in since the look above, and a space that this
        // gateway is out of takes no further leave.
        return match departed(gateway, space).await {
            Ok(Some(departure)) => Ok(departure),
            _ => Err(refusal.into()),
        };
    }
    gateway.broker.flush();
    Err(Error::new(
        Outcome::LeavePending,
        "another member still has to commit the removal",
    ))
}

/// What the gateway left behind in `space`, once it is out of it.
async fn departed(gateway: &Gateway, space: SpaceId) -> Result<Option<serde_json::Value>> {
    let info = gateway.endpoint.space_info(space).await?;
    if info.state != rtk_sdk::SpaceState::Removed {
        return Ok(None);
    }
    let ended_secrets = gateway
        .endpoint
        .shared_secrets(space, gateway.principal, None, Default::default())
        .await?;
    serde_json::to_value(dto::Departure {
        generation: info.policy_generation,
        seq: info.cursor,
        ended_secrets,
    })
    .map(Some)
    .map_err(|_| Error::from(Outcome::Malformed))
}

/// Ask to join a space as an ordinary member (§13.9). Whoever approves sees what this gateway is
/// and who operates it, because its declaration travels with the request. The exchange goes on by
/// itself from here, across restarts, until it is decided or lapses.
async fn join(gateway: &Gateway, input: dto::JoinRequest) -> Result<serde_json::Value> {
    // A gateway becomes an ordinary member by asking; a link would make it a guest.
    let (Some(space), None, None) = (input.space, &input.link, &input.introduction) else {
        return Err(Outcome::UnsupportedForReachClass.into());
    };
    let mut id = [0; 16];
    crypto::OsRng.fill_bytes(&mut id);
    let request = RequestId::from_bytes(id);
    let key = gateway
        .broker
        .space_join_key(&gateway.endpoint, space, Some(&gateway.observer))
        .await
        .map_err(|e| Error::new(e.outcome(), "the space takes no join requests from here"))?;
    // The request introduces this gateway to an approver that may never have met it.
    gateway
        .endpoint
        .refresh_own_lookup(&gateway.observer)
        .await?;
    gateway
        .endpoint
        .prepare_join_egress(gateway.join_declaration(space)?)
        .await?;
    let sealed = gateway
        .endpoint
        .prepare_join_request_with_key(space, request, key, input.note)
        .await?;
    let code = gateway.endpoint.join_request(request).await?.code;
    let progress = gateway.endpoint.queue_join_submission(sealed).await?;
    let view = join_view(progress);
    serde_json::to_value(dto::JoinView {
        next_step: dto::JoinView::next_step(&view.state),
        space: view.space,
        request: view.request,
        state: view.state,
        deadline: view.deadline,
        outcome: view.outcome,
        accepted: view.accepted,
        code,
        guest_of: None,
    })
    .map_err(|_| Error::from(Outcome::Malformed))
}

async fn joining(gateway: &Gateway, input: dto::RequestRef) -> Result<serde_json::Value> {
    let progress = gateway
        .endpoint
        .join_progress(input.request)
        .await?
        .filter(|progress| progress.space == input.space)
        .ok_or(Outcome::NotFound)?;
    serde_json::to_value(dto::RequestDetail {
        claim: None,
        status: join_view(progress),
        request: None,
        result: None,
    })
    .map_err(|_| Error::from(Outcome::Malformed))
}

fn join_view(progress: rtk_sdk::JoinProgress) -> dto::RequestView {
    use rtk_sdk::JoinStatus;
    dto::RequestView {
        space: progress.space,
        request: progress.request,
        deadline: progress.expires,
        state: match progress.status {
            JoinStatus::Pending => dto::RequestStateView::Submitted,
            _ => dto::RequestStateView::OperationallyClosed,
        },
        accepted: progress.status == JoinStatus::Admitted,
        wake: None,
        waiting: progress.waiting,
        outcome: match progress.status {
            JoinStatus::Pending | JoinStatus::Admitted => None,
            JoinStatus::NotAdmitted => Some(Outcome::NotAdmitted),
            JoinStatus::Failed(outcome) => Some(outcome),
        },
        result: None,
    }
}

/// End a delegate: nothing it sends or has queued is taken from here on, and the members' list
/// of who receives plaintext loses it. The gateway is the only one that ever accepted its
/// credential, so its own durable record is what ends it.
async fn revoke(gateway: &Gateway, principal: PrincipalId) -> Result<serde_json::Value> {
    let ended = gateway.auth.revoke(principal).await?;
    // The members are told at once, and the operator does not have to wait for the broker.
    gateway.changed.notify_one();
    let delegate = ended.ok_or(Outcome::NotFound)?;
    delegate_view(gateway, &delegate, dto::DelegateState::Revoked, None).await
}

pub(crate) async fn view(gateway: &Gateway) -> Result<serde_json::Value> {
    // Liveness is checked against the required custodian as well as the serving process.
    gateway.custodian.conformance().await?;
    let registrations = gateway.auth.registrations().await?;
    let delegates: BTreeSet<_> = registrations.iter().map(|entry| entry.principal).collect();
    let spaces: BTreeSet<_> = registrations.iter().map(|entry| entry.space).collect();
    let mut details = Vec::new();
    for registration in &registrations {
        details.push(described(gateway, registration, dto::DelegateState::Active, None).await?);
    }
    let mut closed = Vec::new();
    for space in spaces {
        closed.extend(closed_authors(gateway, space).await?);
    }
    serde_json::to_value(dto::GatewayView {
        service_confinement: rtk_sdk::services::ipc::service_confinement(),
        principal: gateway.principal,
        operator: gateway.declaration.operator.to_string(),
        infrastructure: gateway.declaration.infrastructure.to_string(),
        delegates: delegates.into_iter().collect(),
        details,
        closed,
    })
    .map_err(|_| Error::from(Outcome::Malformed))
}

/// The members of `space` whose messages no delegate can read now (§12.9). Only the operator gets names.
async fn closed_authors(
    gateway: &Gateway,
    space: SpaceId,
) -> Result<Option<dto::GatewayClosedAuthors>> {
    let mut authors = match gateway.endpoint.space_info(space).await {
        Ok(info) => info.members,
        // The gateway is no longer in this space, and serves nobody there.
        Err(error) if error.outcome() == Outcome::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    authors.remove(&gateway.principal);
    let decided = gateway
        .endpoint
        .consent_projections(space, authors.clone())
        .await?;
    let freshness = gateway
        .endpoint
        .security_bounds()
        .await?
        .consent_freshness();
    let now = gateway.endpoint.now();
    authors.retain(|author| {
        decided
            .fresh(*author, space, now, freshness)
            .is_none_or(|decision| decision.value != DerivativeValue::Allow)
    });
    if authors.is_empty() {
        return Ok(None);
    }
    let explanation = match gateway.endpoint.require_mechanism("consent.manifest").await {
        Err(error) if matches!(error.outcome(), Outcome::CapabilityWithdrawn { .. }) =>
            "Consent publication has been withdrawn. Delegates get `not-found`. Ask members to read the space in their native client until a release restores this capability.".to_owned(),
        Err(error) => return Err(error.into()),
        Ok(()) => format!(
        "Delegates get `not-found` until the author permits disclosure. An expired allow is renewed on reconnect. \
         For a first decision the author can run `rtk consent publish-derivatives --args '{{\"space\":\"{space}\",\"value\":\"allow\"}}'`. \
         To change an earlier restriction, run `rtk consent widen {space}` and confirm the displayed decision.",
    ),
    };
    Ok(Some(dto::GatewayClosedAuthors {
        space,
        authors: authors.into_iter().collect(),
        explanation,
    }))
}

fn named(assistant: dto::HostedAssistant) -> Assistant {
    match assistant {
        dto::HostedAssistant::Grokbot => Assistant::Grokbot,
        dto::HostedAssistant::Muse => Assistant::Muse,
        dto::HostedAssistant::Dots => Assistant::Dots,
        dto::HostedAssistant::ClaudeConnector => Assistant::ClaudeConnector,
        dto::HostedAssistant::ChatgptConnector => Assistant::ChatgptConnector,
        dto::HostedAssistant::OpenapiActions => Assistant::OpenapiActions,
        dto::HostedAssistant::N8nHttp => Assistant::N8nHttp,
    }
}

fn hosted(assistant: &Assistant) -> dto::HostedAssistant {
    match assistant {
        Assistant::Grokbot => dto::HostedAssistant::Grokbot,
        Assistant::Muse => dto::HostedAssistant::Muse,
        Assistant::Dots => dto::HostedAssistant::Dots,
        Assistant::ClaudeConnector => dto::HostedAssistant::ClaudeConnector,
        Assistant::ChatgptConnector => dto::HostedAssistant::ChatgptConnector,
        Assistant::OpenapiActions => dto::HostedAssistant::OpenapiActions,
        Assistant::N8nHttp => dto::HostedAssistant::N8nHttp,
    }
}

/// Record a dated examination of a named assistant (§25 A1): a signed record, or the
/// operator's own failed check.
async fn examine(
    gateway: &Gateway,
    config: &GatewayConfig,
    input: dto::GatewayExamineRequest,
) -> Result<serde_json::Value> {
    let assistant = named(input.assistant);
    match input.record {
        Some(record) => {
            let record: ExaminationRecord = serde_json::from_value(record)
                .map_err(|_| Error::new(Outcome::Malformed, "examination record"))?;
            if record.classification.assistant != assistant {
                return Err(Error::new(
                    Outcome::PolicyDenied,
                    "the record is about another assistant",
                ));
            }
            crate::launch::examine(&gateway.auth, config, record).await?;
        }
        None => {
            gateway
                .auth
                .record_failed_examination(assistant.clone())
                .await?
        }
    }
    let record = gateway.auth.classification(assistant).await?;
    let now = gateway.endpoint.now();
    serde_json::to_value(dto::GatewayExaminationView {
        assistant: input.assistant,
        reach: record.reach.display(now),
        enforcement: record.enforcement.display(now),
        wake: record.wake.display(now),
        delegates_permitted: record.permits_delegate(now),
        demoted_at: record.demoted_at,
    })
    .map_err(|_| Error::from(Outcome::Malformed))
}

async fn create(
    gateway: &Gateway,
    state: &Path,
    input: dto::DelegateCreateRequest,
) -> Result<serde_json::Value> {
    let expiry = input.expiry;
    let (registration, bearer) = provision(gateway, input).await?;
    let mut id = [0; 16];
    crypto::OsRng.fill_bytes(&mut id);
    let proposal = ProposalId::from_bytes(id);
    let directory = state.join("delegate-handoffs");
    gateway
        .pool
        .submit(move || hand_off(&directory, proposal, expiry, &bearer))?
        .await??;
    delegate_view(
        gateway,
        &registration,
        dto::DelegateState::Active,
        Some(proposal),
    )
    .await
}

/// Let a delegate in with a capability this gateway makes for it, and return that credential.
pub(crate) async fn provision(
    gateway: &Gateway,
    input: dto::DelegateCreateRequest,
) -> Result<(DelegateRegistration, zeroize::Zeroizing<String>)> {
    let (Some(DelegateClass::Gd), Some(principal), None) =
        (input.class, input.principal, &input.program)
    else {
        return Err(Outcome::UnsupportedForReachClass.into());
    };
    if !input.secrets.is_empty() {
        gateway.custodian.conformance().await?;
        if gateway.custodian.class() == rtk_sdk::services::types::CustodianClass::Sc3 {
            return Err(Outcome::UnsupportedForReachClass.into());
        }
    }
    let space = gateway.endpoint.space_info(input.space).await?;
    // Members read this name beside what the delegate writes. It is no member's (§10.6).
    if principal == gateway.principal || space.members.contains(&principal) {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "this principal is a member of the space; name the agent by an ID of its own",
        ));
    }
    // A space joined a moment ago has no confirmed burns yet, and no read passes without them. The
    // delegate can start when it has its credential, not at the next turn of the upkeep.
    gateway.broker.refresh_authority().await?;
    let threads: BTreeSet<_> = if input.threads.is_empty() {
        [space.main_thread].into()
    } else {
        input.threads.into_iter().collect()
    };
    let rights: BTreeSet<_> = input.rights.into_iter().collect();
    let capability = gateway
        .endpoint
        .delegate_capability(input.space, threads.clone(), rights.clone(), input.expiry)
        .await?;
    // The capability names a key of this device that the members learn in the space's sequence.
    gateway.broker.flush();
    let token =
        policy::CapabilityToken::from_bytes(capability.0).map_err(|e| Error::from(e.outcome()))?;
    let mut gifts = Vec::new();
    for handle in input.secrets.into_iter().collect::<BTreeSet<_>>() {
        gifts.push(
            gateway
                .endpoint
                .gateway_secret(input.space, handle)
                .await?
                .gift,
        );
    }
    let registration = DelegateRegistration {
        gifts,
        principal,
        holder: gateway.endpoint.device_key(),
        signature_key: None,
        space: input.space,
        threads,
        rights,
        assistant: input.assistant.map(named),
        services: input
            .services
            .into_iter()
            .map(|service| DelegateService {
                name: service.name,
                operator: Some(service.operator),
                infrastructure: service.infrastructure,
            })
            .collect(),
        expires: Some(input.expiry),
    };
    // What goes into an `Authorization: Bearer` header, so that the file can be used as it is.
    let bearer = zeroize::Zeroizing::new(
        data_encoding::BASE64URL_NOPAD.encode(&zeroize::Zeroizing::new(token.to_bytes())),
    );
    // Members learn of the delegate before it can read anything (§7.10). AuthStore then holds it
    // to the bearer ceiling and to the gateway's current authority.
    gateway.admit_delegate(registration.clone(), token).await?;
    Ok((registration, bearer))
}

/// Leave the credential in a private file for whoever hands it to the agent.
fn hand_off(directory: &Path, proposal: ProposalId, expiry: Timestamp, bearer: &str) -> Result<()> {
    use std::io::Write;
    let failed = |_| Error::from(Outcome::Failed);
    crate::custodian::secure_dir(directory)?;
    let write = |name: String, bytes: &[u8]| -> Result<()> {
        let mut file = crypto::private_fs::create(directory.join(name)).map_err(failed)?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(failed)
    };
    // The expiry marker comes before the bearer, so that a crash cannot strand a credential that
    // the expiry sweep cannot identify.
    let expiry =
        rtk_sdk::services::codec::to_vec(&expiry).map_err(|_| Error::from(Outcome::Malformed))?;
    write(format!("{proposal}.expires"), &expiry)?;
    write(proposal.to_string(), bearer.as_bytes())?;
    crypto::private_fs::sync_directory(directory).map_err(failed)
}

async fn delegate_view(
    gateway: &Gateway,
    delegate: &DelegateRegistration,
    state: dto::DelegateState,
    credential_proposal: Option<ProposalId>,
) -> Result<serde_json::Value> {
    serde_json::to_value(described(gateway, delegate, state, credential_proposal).await?)
        .map_err(|_| Error::from(Outcome::Malformed))
}

async fn described(
    gateway: &Gateway,
    delegate: &DelegateRegistration,
    state: dto::DelegateState,
    credential_proposal: Option<ProposalId>,
) -> Result<dto::DelegateView> {
    let examined = match &delegate.assistant {
        Some(assistant) => gateway
            .auth
            .classification(assistant.clone())
            .await?
            .status(gateway.endpoint.now()),
        None => "no named tool, so nothing about it was examined".into(),
    };
    Ok(dto::DelegateView {
        proof: Some(dto::GatewayDelegateProof {
            signs_requests: delegate.signature_key.is_some(),
            tool: delegate.assistant.as_ref().map(hosted),
            examined,
        }),
        principal: delegate.principal,
        class: DelegateClass::Gd,
        space: delegate.space,
        threads: delegate.threads.iter().copied().collect(),
        rights: delegate.rights.iter().cloned().collect(),
        secrets: delegate.gifts.iter().map(|gift| gift.handle).collect(),
        expires: delegate.expires.unwrap_or(Timestamp::UNIX_EPOCH),
        state,
        credential_proposal,
        credential_file: None,
        started: false,
        isolation: labels::catalog::GATEWAY_ISOLATION.into(),
        isolation_unavailable: None,
        exit: None,
        output: None,
    })
}

pub(crate) fn sweep_handoffs(directory: &Path, now: Timestamp) -> Result<()> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Outcome::Failed.into()),
    };
    let mut removed = false;
    for entry in entries {
        let entry = entry.map_err(|_| Error::from(Outcome::Failed))?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("expires") {
            continue;
        }
        let expiry: Timestamp = match std::fs::read(&path)
            .ok()
            .and_then(|bytes| rtk_sdk::services::codec::from_slice(&bytes).ok())
        {
            Some(expiry) => expiry,
            None => continue,
        };
        if expiry > now {
            continue;
        }
        let Some(token) = path.file_stem() else {
            continue;
        };
        let token = directory.join(token);
        match std::fs::remove_file(token) {
            Ok(()) => removed = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Outcome::Failed.into()),
        }
        match std::fs::remove_file(path) {
            Ok(()) => removed = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Outcome::Failed.into()),
        }
    }
    if removed {
        crypto::private_fs::sync_directory(directory).map_err(|_| Error::from(Outcome::Failed))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::sweep_handoffs;
    use rtk_sdk::services::types::Timestamp;

    #[test]
    fn expired_handoff_and_expiry_marker_are_removed() {
        let directory = tempfile::tempdir().unwrap();
        let proposal = directory.path().join("proposal");
        let marker = directory.path().join("proposal.expires");
        std::fs::write(&proposal, [1, 2, 3]).unwrap();
        std::fs::write(
            &marker,
            rtk_sdk::services::codec::to_vec(&Timestamp::UNIX_EPOCH).unwrap(),
        )
        .unwrap();
        sweep_handoffs(directory.path(), Timestamp::from_millis(1)).unwrap();
        assert!(!proposal.exists());
        assert!(!marker.exists());
    }
}
