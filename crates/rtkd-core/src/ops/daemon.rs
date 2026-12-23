use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

/// Shutdown of the endpoint supervisor is owned by `rtkd run`, never by a detached task.
#[derive(Clone)]
pub struct Lifecycle {
    endpoint_running: Arc<AtomicBool>,
    pub shutdown: tokio_util::sync::CancellationToken,
    pub(super) reminders: Arc<tokio::sync::Notify>,
    /// What each local agent's adapter is doing.
    pub(crate) adapters: Arc<crate::agent::Adapters>,
    /// Asks for an introduction pass now, by whoever waits for one to finish.
    pub(super) introductions: Arc<tokio::sync::Notify>,
    /// The execution cell of `secret.use`, kept between its calls.
    #[cfg(feature = "notify")]
    pub(crate) bound_uses: Arc<crate::bound_use::BoundUses>,
}
impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            endpoint_running: Arc::new(AtomicBool::new(true)),
            shutdown: Default::default(),
            reminders: Default::default(),
            adapters: Default::default(),
            introductions: Default::default(),
            #[cfg(feature = "notify")]
            bound_uses: Default::default(),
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
                        context.agents.attach().await;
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
            if input.system {
                // Service identities need the administrator's consent, which a running daemon,
                // under the user's own account, cannot give (§17.5).
                return Err(if cfg!(target_os = "linux") {
                    Error::denied(
                        "a system install needs root: run `rtk install --system` with the signed distribution as root",
                    )
                } else {
                    Error::absent("system service installation on this platform")
                });
            }
            let executable = std::env::current_exe()?;
            // The installed daemon is running: its bytes were verified when they were put there, by
            // the distribution or, since then, by the release channel (§7.8), and are in place.
            let installed = context
                .state_dir
                .join("bin")
                .join(format!("rtkd{}", std::env::consts::EXE_SUFFIX));
            if !input.system
                && let (Ok(running), Ok(installed)) =
                    (executable.canonicalize(), installed.canonicalize())
                && running == installed
            {
                return crate::api::completed(operation, rtk_api::dto::Empty {});
            }
            let signers = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?
                .release_signers()
                .to_vec();
            let sdk = context.endpoint()?.endpoint().clone();
            let state = context.state_dir.clone();
            let source_bytes = signed_executable(
                &sdk,
                &state,
                DISTRIBUTION,
                "rtkd",
                executable.clone(),
                signers.clone(),
            )
            .await?
            .ok_or_else(|| {
                Error::refused(
                    Outcome::SignatureInvalid,
                    "signed distribution artifact required",
                )
            })?;
            // T-CELL's cell init ships beside rtkd under its own signed artifact (§7.11), and is
            // installed beside it only when that artifact verifies its exact bytes.
            let cell_init = signed_executable(
                &sdk,
                &state,
                CELL_INIT_DISTRIBUTION,
                CELL_INIT,
                executable.with_file_name(format!("{CELL_INIT}{}", std::env::consts::EXE_SUFFIX)),
                signers,
            )
            .await?;
            let directory = context.state_dir.join("bin");
            tokio::task::spawn_blocking(move || -> Result<()> {
                rtk_ipc::ensure_secure_socket_dir(&directory)?;
                install_binary(&directory, "rtkd", &source_bytes)?;
                if let Some(cell_init) = cell_init {
                    install_binary(&directory, CELL_INIT, &cell_init)?;
                }
                Ok(())
            })
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "user installation"))??;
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
    // An installed custodian is its own service: it runs if it answers its client.
    #[cfg(target_os = "linux")]
    if let Some(peer @ crate::custody::CustodianPeer::Service(_)) = &context.custodian {
        running.retain(|role| *role != rtk_api::dto::DaemonRole::Custodian);
        if peer.describe().await.is_ok() {
            running.push(rtk_api::dto::DaemonRole::Custodian);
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
    let mut rejoining = Vec::new();
    if let Some(endpoint) = &context.endpoint {
        if !running.contains(&rtk_api::dto::DaemonRole::Broker)
            && endpoint.sequencer().await.is_ok()
        {
            running.push(rtk_api::dto::DaemonRole::Broker);
        }
        rejoining = endpoint
            .endpoint()
            .awaited_readmissions()
            .await
            .map_err(domain)?;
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
            // Or a position the broker says burned without proving it.
            _ => endpoint
                .endpoint()
                .unproven_burn()
                .await
                .map_err(domain)?
                .map(|(space, seq, outcome)| rtk_api::dto::Held::Delivery {
                    space,
                    seq,
                    outcome,
                }),
        };
    }
    let clock = context
        .endpoint
        .as_ref()
        .and_then(|endpoint| endpoint.endpoint().clock_difference())
        .map(|(by, ahead)| rtk_api::dto::ClockDifference { by, ahead });
    let mut expiring: Vec<rtk_api::dto::Expiring> = Vec::new();
    for agent in context
        .endpoint
        .iter()
        .cloned()
        .chain(context.agents.endpoints().await)
    {
        for overdue in crate::renewal::overdue(&agent).await {
            if !expiring.contains(&overdue) {
                expiring.push(overdue);
            }
        }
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
            classes: context.current_classes().await,
            held,
            expiring,
            clock,
            rejoining,
        },
    )
}

/// The signed distribution artifact of `rtkd` in the state directory (§20.1).
const DISTRIBUTION: &str = "distribution.rce";
/// T-CELL's cell init (§7.11), shipped beside `rtkd`.
pub(crate) const CELL_INIT: &str = "rtk-cell-init";
/// The signed distribution artifact of the cell init in the state directory.
pub(crate) const CELL_INIT_DISTRIBUTION: &str = "cell-init-distribution.rce";

/// The exact bytes of `path` when the signed artifact `artifact` in `state` covers them for
/// `name` under a configured release signer; none when there is no such artifact. An artifact
/// that does not verify those bytes is `signature-invalid`.
async fn signed_executable(
    sdk: &rtk_sdk::Endpoint,
    state: &std::path::Path,
    artifact: &str,
    name: &'static str,
    path: std::path::PathBuf,
    signers: Vec<rtk_crypto::VerifyingKey>,
) -> Result<Option<Vec<u8>>> {
    let bytes = match tokio::fs::read(state.join(artifact)).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let artifact = rtk_codec::from_slice::<
        rtk_proto::Signed<rtk_sdk::installation::DistributionArtifact>,
    >(&bytes)
    .map_err(|_| Error::refused(Outcome::SignatureInvalid, "distribution artifact"))?;
    let (digest, executable) = tokio::task::spawn_blocking(move || {
        std::fs::read(path).map(|bytes| (rtk_crypto::sha256(&bytes), bytes))
    })
    .await
    .map_err(|_| Error::refused(Outcome::Failed, "distribution digest"))??;
    sdk.verify_distribution_artifact(artifact, name, digest, signers)
        .await
        .map_err(domain)?;
    Ok(Some(executable))
}

/// Install `bytes` as `name` in `directory`, private to this user; an existing file must
/// already be exactly these bytes.
fn install_binary(directory: &std::path::Path, name: &str, bytes: &[u8]) -> Result<()> {
    let target = directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    if target.try_exists()? {
        if std::fs::symlink_metadata(&target)?.file_type().is_symlink()
            || std::fs::read(&target)? != bytes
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
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    staged.write_all(bytes)?;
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
}
