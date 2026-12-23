//! Installation of the separate SDK-only gateway (PRD §25 B2), and its management over
//! inherited, bounded IPC pipes.
//!
//! `<state>/gateway/` holds the gateway's release channel as the operator's installer delivered
//! it (`channel.rce`), what the channel accepted (`release.db`) and the installed program. The
//! gateway has its own version line, so none of it is shared with the daemon's own updates. The
//! channel is read from there and never taken from a caller: whoever names the release signers
//! chooses the program that runs.
use super::*;
use std::{path::Path, process::Stdio, time::Duration};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const LIMIT: usize = rtk_api::dto::MAX_JSON_BYTES;

fn directory(state: &Path) -> std::path::PathBuf {
    state.join("gateway")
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
        let channel = directory(state).join("channel.rce");
        if !channel.try_exists()? {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "the gateway's release channel is not provisioned",
            ));
        }
        let before = crate::release::installed(&directory(state), &program(state))
            .await
            .ok();
        let release = crate::release::refresh(&directory(state), &channel, &program(state))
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
        tokio::spawn(exchange(slot, state.to_owned(), request))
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
            crate::release::installed(&directory(state), &executable).await?;
            let mut child = Command::new(executable)
                .arg("managed")
                .arg(state.join("gateway.json"))
                .env_clear()
                .envs(crate::process::child_environment())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .kill_on_drop(true)
                .spawn()
                .map_err(|_| Error::refused(Outcome::TargetUnavailable, "gateway executable"))?;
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
        rtk_ipc::write_frame(&mut process.input, &bytes, LIMIT).await?;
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
