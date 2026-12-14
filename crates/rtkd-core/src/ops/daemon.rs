use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

/// Shutdown of the endpoint supervisor is owned by `rtkd run`, never by a detached task.
#[derive(Clone)]
pub struct Lifecycle {
    endpoint_running: Arc<AtomicBool>,
    pub shutdown: tokio_util::sync::CancellationToken,
    pub(super) reminders: Arc<tokio::sync::Notify>,
}
impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            endpoint_running: Arc::new(AtomicBool::new(true)),
            shutdown: Default::default(),
            reminders: Default::default(),
        }
    }
}
impl Lifecycle {
    pub(super) fn require_endpoint(&self) -> Result<()> {
        if !self.endpoint_running.load(Ordering::Acquire) {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "endpoint stopped",
            ));
        }
        Ok(())
    }
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match (operation, request) {
        (OperationId::DaemonStatus, Request::DaemonStatus(_)) => status(operation, &context).await,
        (OperationId::DaemonStart, Request::DaemonStart(input)) => {
            match input.role {
                rtk_api::dto::DaemonRole::Endpoint => context.lifecycle.require_endpoint()?,
                rtk_api::dto::DaemonRole::Custodian => {
                    let mut peer = context
                        .peers
                        .iter()
                        .find(|(role, _)| *role == ProcessRole::Custodian)
                        .map(|(_, handle)| handle.clone())
                        .ok_or_else(|| Error::refused(Outcome::NotFound, "configured custodian"))?;
                    peer.start().await?;
                }
                rtk_api::dto::DaemonRole::Broker => {
                    if let Some((_, peer)) = context
                        .peers
                        .iter()
                        .find(|(role, _)| *role == ProcessRole::Broker)
                    {
                        peer.clone().start().await?;
                    } else {
                        context.endpoint()?.start_embedded_broker().await?;
                    }
                }
                _ => return Err(Error::refused(Outcome::NotFound, "configured daemon role")),
            }
            status(operation, &context).await
        }
        (OperationId::DaemonStop, Request::DaemonStop(input)) => {
            match input.role {
                rtk_api::dto::DaemonRole::Endpoint => {
                    context
                        .lifecycle
                        .endpoint_running
                        .store(false, Ordering::Release);
                    context.lifecycle.shutdown.cancel();
                }
                rtk_api::dto::DaemonRole::Custodian => {
                    let mut peer = context
                        .peers
                        .iter()
                        .find(|(role, _)| *role == ProcessRole::Custodian)
                        .map(|(_, handle)| handle.clone())
                        .ok_or_else(|| Error::refused(Outcome::NotFound, "configured custodian"))?;
                    peer.stop().await?;
                }
                rtk_api::dto::DaemonRole::Broker => {
                    if let Some((_, peer)) = context
                        .peers
                        .iter()
                        .find(|(role, _)| *role == ProcessRole::Broker)
                    {
                        peer.clone().stop().await?;
                    } else {
                        context.endpoint()?.stop_embedded_broker().await?;
                    }
                }
                _ => return Err(Error::refused(Outcome::NotFound, "configured daemon role")),
            }
            status(operation, &context).await
        }
        (OperationId::Install, Request::Install(input)) => {
            if input.system && !cfg!(target_os = "linux") {
                return Err(Error::absent(
                    "system service installation on this platform",
                ));
            }
            let executable = std::env::current_exe()?;
            let bytes = match tokio::fs::read(context.state_dir.join("distribution.rce")).await {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(Error::refused(
                        Outcome::SignatureInvalid,
                        "signed distribution artifact required",
                    ));
                }
                Err(error) => return Err(error.into()),
            };
            let artifact = rtk_codec::from_slice::<
                rtk_proto::Signed<rtk_sdk::installation::DistributionArtifact>,
            >(&bytes)
            .map_err(|_| Error::refused(Outcome::SignatureInvalid, "distribution artifact"))?;
            let source = executable.clone();
            let (digest, source_bytes) = tokio::task::spawn_blocking(move || {
                std::fs::read(source).map(|bytes| (rtk_crypto::sha256(&bytes), bytes))
            })
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "distribution digest"))??;
            context
                .endpoint()?
                .endpoint()
                .verify_distribution_artifact(
                    artifact,
                    digest,
                    crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?
                        .release_signers()
                        .to_vec(),
                )
                .await
                .map_err(domain)?;
            if input.system {
                let plan = crate::service::SystemInstall::generate(
                    &crate::service::SystemInstallRequest {
                        executable,
                        roles: vec![ProcessRole::Run, ProcessRole::Custodian],
                    },
                )?;
                // A non-root invocation fails before writes. Privileged activation remains
                // an explicit OS-consented invocation of the native installer.
                tokio::task::spawn_blocking(move || plan.apply(std::path::Path::new("/")))
                    .await
                    .map_err(|_| Error::refused(Outcome::Failed, "system installation"))??;
            } else {
                let directory = context.state_dir.join("bin");
                tokio::task::spawn_blocking(move || -> Result<()> {
                    rtk_ipc::ensure_secure_socket_dir(&directory)?;
                    let target = directory.join(format!("rtkd{}", std::env::consts::EXE_SUFFIX));
                    let source = source_bytes;
                    if target.try_exists()? {
                        if std::fs::symlink_metadata(&target)?.file_type().is_symlink()
                            || std::fs::read(&target)? != source
                        {
                            return Err(Error::denied(
                                "installation target is not this distribution",
                            ));
                        }
                        return Ok(());
                    }
                    use std::io::Write;
                    #[cfg(unix)]
                    use std::os::unix::fs::PermissionsExt;
                    let mut staged = tempfile::NamedTempFile::new_in(&directory)?;
                    staged.write_all(&source)?;
                    #[cfg(unix)]
                    staged
                        .as_file()
                        .set_permissions(std::fs::Permissions::from_mode(0o700))?;
                    staged.as_file().sync_all()?;
                    staged
                        .persist_noclobber(&target)
                        .map_err(|error| Error::from(error.error))?;
                    rtk_crypto::private_fs::sync_directory(directory)?;
                    Ok(())
                })
                .await
                .map_err(|_| Error::refused(Outcome::Failed, "user installation"))??;
            }
            crate::api::completed(operation, rtk_api::dto::Empty {})
        }
        (OperationId::Pair, Request::Pair(_)) => crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no-vetting-record:cpace"),
        ),
        _ => Err(Error::malformed("daemon operation mismatch")),
    }
}
async fn status(operation: OperationId, context: &DispatchContext) -> Result<Value> {
    let mut running = context.running.clone();
    if context.lifecycle.require_endpoint().is_err() {
        running.retain(|role| *role != rtk_api::dto::DaemonRole::Endpoint);
    }
    for (role, peer) in &context.peers {
        let daemon_role = match role {
            ProcessRole::Custodian => Some(rtk_api::dto::DaemonRole::Custodian),
            ProcessRole::Authority => Some(rtk_api::dto::DaemonRole::Authority),
            ProcessRole::Broker => Some(rtk_api::dto::DaemonRole::Broker),
            _ => None,
        };
        if let Some(role) = daemon_role {
            running.retain(|candidate| candidate != &role);
            if peer.check().is_ok() {
                running.push(role);
            }
        }
    }
    if !context
        .peers
        .iter()
        .any(|(role, _)| *role == ProcessRole::Broker)
    {
        running.retain(|role| *role != rtk_api::dto::DaemonRole::Broker);
    }
    let mut held = None;
    if let Some(endpoint) = &context.endpoint {
        if !running.contains(&rtk_api::dto::DaemonRole::Broker)
            && endpoint.sequencer().await.is_ok()
        {
            running.push(rtk_api::dto::DaemonRole::Broker);
        }
        // A broker client that stopped at something it could not handle, a delivery it could not
        // apply, a queued message it could not prepare or a step of its session it could not take,
        // is the operator's to see (PRD P8, §21.3): the retry is bounded, and the bound ends in
        // this report, not in silence.
        held = match endpoint.broker_status().await {
            Some(rtk_sdk::ClientStatus::DeliveryHeld {
                space,
                seq,
                outcome,
            }) => Some(rtk_api::dto::Held::Delivery {
                space,
                seq,
                outcome,
            }),
            Some(rtk_sdk::ClientStatus::SendHeld {
                space,
                entry,
                outcome,
            }) => Some(rtk_api::dto::Held::Send {
                space,
                entry: entry.map(|entry| rtk_api::dto::OutboxId(entry.0)),
                outcome,
            }),
            Some(rtk_sdk::ClientStatus::SessionHeld { step, outcome }) => {
                Some(rtk_api::dto::Held::Session {
                    step: match step {
                        rtk_sdk::SessionStep::Start => rtk_api::dto::SessionStep::Start,
                        rtk_sdk::SessionStep::Resume => rtk_api::dto::SessionStep::Resume,
                        rtk_sdk::SessionStep::Reports => rtk_api::dto::SessionStep::Reports,
                    },
                    outcome,
                })
            }
            _ => None,
        };
    }
    crate::api::completed(
        operation,
        rtk_api::dto::DaemonStatus {
            retirement_overdue: context
                .endpoint
                .as_ref()
                .is_some_and(|e| e.endpoint().disclosure_retirement_overdue())
                || context.agents.disclosure_retirement_overdue().await,
            running,
            classes: context.classes.clone(),
            held,
        },
    )
}
