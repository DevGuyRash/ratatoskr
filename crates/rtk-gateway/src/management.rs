//! Trusted parent control channel. It is never exposed on the delegate HTTP listener.
use crate::classification::{Assistant, ExaminationRecord};
use crate::{DelegateRegistration, Error, Gateway, Result};
use rtk_sdk::services::{
    api::{OperationId, Request, dto},
    crypto::{self, rand_core::RngCore},
    ipc, policy,
    types::{DelegateClass, HasOutcome, Outcome, ProposalId, Timestamp},
};
use std::{path::Path, sync::Arc};

const LIMIT: usize = dto::MAX_JSON_BYTES;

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
        let bytes = ipc::read_frame(&mut input, LIMIT)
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
        let value = crate::server::operation_response(operation, result);
        let bytes = serde_json::to_vec(&value).map_err(|_| Error::from(Outcome::Malformed))?;
        operation
            .spec()
            .validate_response(&bytes)
            .map_err(|e| Error::from(e.outcome()))?;
        ipc::write_frame(&mut self.output, &bytes, LIMIT)
            .await
            .map_err(|e| Error::from(e.outcome()))?;
        #[cfg(windows)]
        tokio::io::AsyncWriteExt::flush(&mut self.output)
            .await
            .map_err(|_| Error::from(Outcome::Failed))?;
        Ok(())
    }

    pub async fn serve(
        &mut self,
        gateway: &Arc<Gateway>,
        config: &crate::launch::GatewayConfig,
    ) -> Result<()> {
        loop {
            let bytes = match ipc::read_frame(&mut self.input, LIMIT).await {
                Ok(bytes) => bytes,
                Err(ipc::IpcError::UnexpectedEof) => return Ok(()),
                Err(error) => return Err(Error::from(error.outcome())),
            };
            let request = Request::from_json(&bytes).map_err(|e| Error::from(e.outcome()))?;
            let operation = request.operation();
            let result = match request {
                Request::GatewayStart(input) => {
                    if input == self.start {
                        view(gateway).await
                    } else {
                        Err(Outcome::PolicyDenied.into())
                    }
                }
                Request::GatewayStatus(_) => view(gateway).await,
                Request::GatewayStop(_) => {
                    self.stopped = true;
                    return Ok(());
                }
                Request::GatewayExamine(input) => examine(gateway, config, input).await,
                Request::DelegateCreate(input) => create(gateway, &config.state, input).await,
                Request::DelegateRevoke(input) => {
                    match gateway.auth.revoke(input.principal).await {
                        // The SDK persists the local hold but has no principal-journal receipt.
                        // Do not invent the generation/sequence required by Committed.
                        Ok(()) => Err(Error::new(
                            Outcome::OutcomeUnknown { reason: None },
                            "delegate revoked locally; sequenced revocation receipt unavailable",
                        )),
                        Err(error) => Err(error),
                    }
                }
                _ => Err(Outcome::PolicyDenied.into()),
            };
            self.send(operation, result).await?;
        }
    }
}

pub(crate) async fn view(gateway: &Gateway) -> Result<serde_json::Value> {
    // Liveness is checked against the required custodian as well as the serving process.
    gateway.custodian.conformance().await?;
    let delegates = gateway
        .auth
        .registrations()
        .await?
        .into_iter()
        .map(|registration| registration.principal)
        .collect::<std::collections::BTreeSet<_>>();
    serde_json::to_value(dto::GatewayView {
        principal: gateway.declaration.principal,
        operator: gateway.declaration.operator.to_string(),
        infrastructure: gateway.declaration.infrastructure.clone(),
        delegates: delegates.into_iter().collect(),
    })
    .map_err(|_| Error::from(Outcome::Malformed))
}

/// Record a dated examination of a named assistant (§25 A1): a signed record, or the
/// operator's own failed check.
async fn examine(
    gateway: &Gateway,
    config: &crate::launch::GatewayConfig,
    input: dto::GatewayExamineRequest,
) -> Result<serde_json::Value> {
    let assistant = match input.assistant {
        dto::HostedAssistant::Grokbot => Assistant::Grokbot,
        dto::HostedAssistant::Muse => Assistant::Muse,
        dto::HostedAssistant::Dots => Assistant::Dots,
    };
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
    serde_json::to_value(dto::GatewayExaminationView {
        assistant: input.assistant,
        reach: record.reach.display(),
        enforcement: record.enforcement.display(),
        wake: record.wake.display(),
        delegates_permitted: record.permits_delegate(gateway.endpoint.now()),
        demoted_at: record.demoted_at,
    })
    .map_err(|_| Error::from(Outcome::Malformed))
}

async fn create(
    gateway: &Gateway,
    state: &Path,
    input: dto::DelegateCreateRequest,
) -> Result<serde_json::Value> {
    let (Some(DelegateClass::Gd), Some(principal), None) =
        (input.class, input.principal, &input.program)
    else {
        return Err(Outcome::UnsupportedForReachClass.into());
    };
    // Secrets are never used for a gateway delegate (§7.11), and one is bound to one thread.
    if !input.secrets.is_empty() || input.threads.len() > 1 {
        return Err(Outcome::UnsupportedForReachClass.into());
    }
    let space = gateway.endpoint.space_info(input.space).await?;
    let lifetime = input
        .expiry
        .checked_since(gateway.endpoint.now())
        .filter(|duration| duration.as_millis() > 0)
        .ok_or(Outcome::PolicyDenied)?;
    let capability = gateway
        .endpoint
        .grant_capability(
            input.space,
            gateway.endpoint.device_key(),
            input.rights.iter().cloned().collect(),
            lifetime,
        )
        .await?;
    let token =
        policy::CapabilityToken::from_bytes(capability.0).map_err(|e| Error::from(e.outcome()))?;
    let thread = input.threads.first().copied().unwrap_or(space.main_thread);
    let registration = DelegateRegistration {
        principal,
        holder: gateway.endpoint.device_key(),
        signature_key: None,
        space: input.space,
        thread,
        assistant: None,
        services: Vec::new(),
        expires: Some(input.expiry),
    };
    // AuthStore enforces the entire bearer ceiling, against the gateway's current authority.
    let bytes = zeroize::Zeroizing::new(token.to_bytes());
    gateway.auth.register(registration, token).await?;
    gateway.publish_inventory().await?;
    let mut id = [0; 16];
    crypto::OsRng.fill_bytes(&mut id);
    let proposal = ProposalId::from_bytes(id);
    let directory = state.join("delegate-handoffs");
    gateway
        .pool
        .submit(move || -> Result<()> {
            use std::io::Write;
            crate::custodian::secure_dir(&directory)?;
            let mut expiry_file =
                crypto::private_fs::create(directory.join(format!("{proposal}.expires")))
                    .map_err(|_| Error::from(Outcome::Failed))?;
            let expiry_bytes = rtk_sdk::services::codec::to_vec(&input.expiry)
                .map_err(|_| Error::from(Outcome::Malformed))?;
            expiry_file
                .write_all(&expiry_bytes)
                .and_then(|()| expiry_file.sync_all())
                .map_err(|_| Error::from(Outcome::Failed))?;
            // Commit the expiry marker before the bearer so a crash cannot strand a token
            // that the expiry sweep cannot identify.
            let mut file = crypto::private_fs::create(directory.join(proposal.to_string()))
                .map_err(|_| Error::from(Outcome::Failed))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|_| Error::from(Outcome::Failed))?;
            crypto::private_fs::sync_directory(directory)
                .map_err(|_| Error::from(Outcome::Failed))?;
            Ok(())
        })?
        .await??;
    serde_json::to_value(dto::DelegateView {
        principal,
        class: DelegateClass::Gd,
        space: input.space,
        threads: vec![thread],
        rights: input.rights,
        secrets: Vec::new(),
        expires: input.expiry,
        state: dto::DelegateState::Active,
        credential_proposal: Some(proposal),
        credential_file: None,
        started: false,
        isolation: "isolated by the gateway's process and network boundary; compromise of the \
                    gateway exposes every delegate under it"
            .into(),
        isolation_unavailable: None,
        exit: None,
        output: None,
    })
    .map_err(|_| Error::from(Outcome::Malformed))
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
