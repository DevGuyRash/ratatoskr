//! Management of the separate SDK-only gateway over inherited, bounded IPC pipes.
use super::*;
use std::{path::Path, process::Stdio, time::Duration};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const LIMIT: usize = rtk_api::dto::MAX_JSON_BYTES;

#[derive(Default)]
pub struct Manager {
    child: tokio::sync::Mutex<Option<Managed>>,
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

    async fn call(&self, state: &Path, request: Request) -> Result<Value> {
        // Do not queue unbounded management work. Taking ownership before I/O also ensures
        // cancellation closes the pipes and kills the child, never reusing a partial frame.
        let mut slot = self
            .child
            .try_lock()
            .map_err(|_| Error::refused(Outcome::Overloaded, "gateway management busy"))?;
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
                let executable = std::env::current_exe()?.with_file_name("rtk-gateway");
                let mut child = Command::new(executable)
                    .arg("managed")
                    .arg(state.join("gateway.json"))
                    .env_clear()
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(|_| {
                        Error::refused(Outcome::TargetUnavailable, "gateway executable")
                    })?;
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
        let bytes =
            serde_json::to_vec(&request).map_err(|_| Error::malformed("gateway request"))?;
        let exchange = async {
            rtk_ipc::write_frame(&mut process.input, &bytes, LIMIT).await?;
            let response = rtk_ipc::read_frame(&mut process.output, LIMIT).await?;
            operation
                .spec()
                .validate_response(&response)
                .map_err(domain)?;
            serde_json::from_slice::<Value>(&response)
                .map_err(|_| Error::malformed("gateway response"))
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
}

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("gateway operation mismatch"));
    }
    context.endpoint()?;
    context.gateway.call(&context.state_dir, request).await
}
