//! Installation of the separate SDK-only gateway (PRD §25 B2), and its management over
//! inherited, bounded IPC pipes.
//!
//! `<state>/gateway/` holds the gateway's release channel (`channel.rce`), what the channel
//! accepted (`release.db`) and the installed program. The gateway has its own version line, so
//! none of it is shared with the daemon's own updates. The channel comes from the package this
//! daemon belongs to and never from a caller: whoever names the release signers chooses the
//! program that runs.
use super::*;
use std::{path::Path, process::Stdio, time::Duration};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const LIMIT: usize = rtk_api::dto::MAX_JSON_BYTES;

/// The gateway's release line, which names its channel file in a package.
const LINE: &str = "rtk-gateway";

fn directory(state: &Path) -> std::path::PathBuf {
    state.join("gateway")
}

fn kept_channel(state: &Path) -> std::path::PathBuf {
    directory(state).join("channel.rce")
}

/// Keep the channel of the package this program was started from for the daemon of a user
/// install, which runs from the state directory and has no package around it. One that is there
/// stays: the gateway may have been installed from it.
pub(crate) fn keep_channel(state: &Path) -> Result<()> {
    let kept = kept_channel(state);
    if kept.try_exists()? {
        return Ok(());
    }
    let Some(packaged) = crate::user_service::packaged_channel(LINE)? else {
        return Ok(());
    };
    let directory = directory(state);
    std::fs::create_dir_all(&directory)?;
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    std::io::Write::write_all(&mut file, &std::fs::read(packaged)?)?;
    file.as_file().sync_all()?;
    file.persist(&kept).map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(&directory)?;
    Ok(())
}

/// Remove a kept channel that no gateway was installed from, so that a later installation can
/// bring another trust.
pub(crate) fn forget_unused_channel(state: &Path) -> Result<()> {
    if directory(state).join("release.db").try_exists()? {
        return Ok(());
    }
    crate::user_service::remove_file(&kept_channel(state))
}

fn program(state: &Path) -> std::path::PathBuf {
    directory(state).join(format!("rtk-gateway{}", std::env::consts::EXE_SUFFIX))
}

#[derive(Default)]
pub struct Manager {
    child: Arc<tokio::sync::Mutex<Option<Managed>>>,
}

struct Managed {
    child: Child,
    input: ChildStdin,
    output: ChildStdout,
}

impl Manager {
    pub async fn shutdown(&self) {
        if let Some(mut process) = self.child.lock().await.take() {
            drop(process.input);
            if tokio::time::timeout(Duration::from_secs(10), process.child.wait())
                .await
                .is_err()
            {
                let _ = process.child.kill().await;
                let _ = process.child.wait().await;
            }
        }
    }

    /// Fetch the channel's current release, verify it and put it in place. A running gateway
    /// keeps its own copy until it is stopped.
    async fn install(&self, state: &Path) -> Result<Value> {
        let mut slot = self
            .child
            .try_lock()
            .map_err(|_| Error::refused(Outcome::Overloaded, "gateway management busy"))?;
        let running = match slot.as_mut() {
            Some(process) => process.child.try_wait()?.is_none(),
            None => false,
        };
        let kept = kept_channel(state);
        let channel = if kept.try_exists()? {
            kept
        } else {
            crate::user_service::packaged_channel(LINE)?.ok_or_else(|| {
                Error::refused(
                    Outcome::TargetUnavailable,
                    "this daemon came with no release channel for the gateway",
                )
            })?
        };
        let held = crate::release::hold(&directory(state))?;
        let before = crate::release::installed(&directory(state), &program(state))
            .await
            .ok();
        let release = crate::release::refresh(&held, &channel, &program(state))
            .await?
            .artifact;
        let restart_required = running && before.as_ref() != Some(&release);
        crate::api::completed(
            OperationId::GatewayInstall,
            rtk_api::dto::GatewayInstallView {
                version: release.version,
                digest: data_encoding::HEXLOWER.encode(&release.digest),
                restart_required,
            },
        )
    }

    async fn call(&self, state: &Path, request: Request) -> Result<Value> {
        // Do not queue unbounded management work.
        let slot = self
            .child
            .clone()
            .try_lock_owned()
            .map_err(|_| Error::refused(Outcome::Overloaded, "gateway management busy"))?;
        // The exchange goes on when its caller goes away: the gateway serves others, and half a
        // frame would leave nothing to do but end it.
        tokio::spawn(rtk_env::log::task(
            rtk_env::log::Step::Gateway,
            exchange(slot, state.to_owned(), request),
        ))
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "gateway management"))?
    }
}

/// One request and its answer over the pipes of the gateway in `slot`. One that breaks the
/// exchange or does not answer in time is ended: its next answer could belong to this request.
async fn exchange(
    mut slot: tokio::sync::OwnedMutexGuard<Option<Managed>>,
    state: std::path::PathBuf,
    request: Request,
) -> Result<Value> {
    let state = state.as_path();
    let operation = request.operation();
    if let Some(process) = slot.as_mut()
        && process.child.try_wait()?.is_some()
    {
        slot.take();
    }
    let mut process = match slot.take() {
        Some(process) => process,
        _ if operation == OperationId::GatewayStart => {
            if !state.join("gateway.json").try_exists()? {
                return unavailable(operation, "gateway provisioning is missing");
            }
            let executable = program(state);
            // Windows lets a reader refuse writing, renaming and deleting while it holds the file.
            #[cfg(windows)]
            let _held = {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_SHARE_READ: u32 = 1;
                std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(&executable)
                    .map_err(|_| Error::refused(Outcome::TargetUnavailable, "gateway executable"))?
            };
            crate::release::installed(&directory(state), &executable).await?;
            // Linux starts the verified copy itself, whatever is put in its place meanwhile.
            #[cfg(target_os = "linux")]
            let sealed = crate::release::sealed(&directory(state), &executable).await?;
            #[cfg(target_os = "linux")]
            let image = match &sealed {
                Some(copy) => {
                    use std::os::fd::AsRawFd;
                    format!("/proc/self/fd/{}", copy.as_raw_fd()).into()
                }
                None => executable.clone(),
            };
            #[cfg(not(target_os = "linux"))]
            let image = &executable;
            let mut child = Command::new(image)
                .arg("managed")
                .arg(state.join("gateway.json"))
                .env_clear()
                .envs(crate::process::child_environment())
                .envs(rtk_env::log::child_env())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .kill_on_drop(true)
                .spawn()
                .map_err(|_| Error::refused(Outcome::TargetUnavailable, "gateway executable"))?;
            // It waits for its first request, and gets none if it is another program. Dropping it
            // ends it.
            crate::release::started(&directory(state), &executable, child.id()).await?;
            Managed {
                input: child
                    .stdin
                    .take()
                    .ok_or_else(|| Error::malformed("gateway input"))?,
                output: child
                    .stdout
                    .take()
                    .ok_or_else(|| Error::malformed("gateway output"))?,
                child,
            }
        }
        _ => return unavailable(operation, "gateway is not running"),
    };
    let bytes = serde_json::to_vec(&request).map_err(|_| Error::malformed("gateway request"))?;
    let exchange = async {
        rtk_ipc::write_call(&mut process.input, &bytes, LIMIT).await?;
        let response = rtk_ipc::read_frame(&mut process.output, LIMIT).await?;
        operation
            .spec()
            .validate_response(&response)
            .map_err(domain)?;
        serde_json::from_slice::<Value>(&response).map_err(|_| Error::malformed("gateway response"))
    };
    let response = tokio::time::timeout(Duration::from_secs(55), exchange)
        .await
        .map_err(|_| Error::refused(Outcome::TimedOut, "gateway management deadline"))??;
    if operation == OperationId::GatewayStop && response["reply"]["status"] == "completed" {
        drop(process.input);
        let status = tokio::time::timeout(Duration::from_secs(3), process.child.wait())
            .await
            .map_err(|_| Error::refused(Outcome::TimedOut, "gateway shutdown"))??;
        if !status.success() {
            return Err(Error::refused(Outcome::Failed, "gateway shutdown"));
        }
    } else {
        *slot = Some(process);
    }
    Ok(response)
}

pub(super) async fn dispatch(request: Request, context: Arc<DispatchContext>) -> Result<Value> {
    context.endpoint()?;
    match request {
        Request::GatewayInstall(_) => context.gateway.install(&context.state_dir).await,
        request => context.gateway.call(&context.state_dir, request).await,
    }
}
