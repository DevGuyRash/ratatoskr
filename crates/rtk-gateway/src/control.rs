//! The operator's way to a running gateway on its own machine: one private local socket in the
//! gateway's state directory that takes the requests of [`crate::management`]. Only the user the
//! gateway runs as can connect; the kernel names the peer before anything is read. A gateway that
//! a daemon started answers here too.
use crate::{Error, Gateway, Result, launch::GatewayConfig, management};
use rtk_sdk::services::{
    api::{OperationId, Request, dto},
    ipc,
    types::{HasOutcome, Outcome},
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const SOCKET: &str = "control.sock";
const LIMIT: usize = dto::MAX_JSON_BYTES;
/// Joining and creating a delegate wait for the broker; nothing the operator asks takes longer.
const DEADLINE: Duration = Duration::from_secs(60);

pub(crate) async fn bind(state: &Path) -> Result<ipc::PeerListener> {
    ipc::PeerListener::bind(state.join(SOCKET), ipc::current_user_id())
        .await
        .map_err(|e| Error::new(e.outcome(), "gateway control socket"))
}

/// Answer one request after the other until the gateway stops or is asked to.
pub(crate) async fn serve(
    listener: ipc::PeerListener,
    gateway: Arc<Gateway>,
    config: Arc<GatewayConfig>,
    stop: CancellationToken,
) -> Result<()> {
    loop {
        let accepted = tokio::select! {
            () = stop.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted,
        };
        let mut stream = match accepted {
            Ok((stream, _)) => stream,
            // Another user, a peer that is already gone, or no descriptor left for a moment.
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let exchange = async {
            let bytes = ipc::read_frame(&mut stream, LIMIT).await?;
            let (operation, result) = match Request::from_json(&bytes) {
                Ok(Request::GatewayStop(_)) => {
                    (OperationId::GatewayStop, Ok(serde_json::json!({})))
                }
                Ok(request) => (
                    request.operation(),
                    management::manage(&gateway, &config, request).await,
                ),
                Err(error) => (OperationId::GatewayStatus, Err(error.outcome().into())),
            };
            let stopping = operation == OperationId::GatewayStop;
            let reply = crate::server::operation_response(operation, result).to_string();
            ipc::write_frame(&mut stream, reply.as_bytes(), LIMIT).await?;
            Ok::<_, ipc::IpcError>(stopping)
        };
        tokio::select! {
            () = stop.cancelled() => return Ok(()),
            done = tokio::time::timeout(DEADLINE, exchange) => {
                if matches!(done, Ok(Ok(true))) {
                    return Ok(());
                }
            }
        }
    }
}

/// Send `request` to the gateway that runs with this state directory.
pub async fn call(state: &Path, request: &Request) -> Result<serde_json::Value> {
    let unavailable = || Error::new(Outcome::TargetUnavailable, "the gateway is not running");
    let mut stream = ipc::connect_stream(state.join(SOCKET))
        .await
        .map_err(|_| unavailable())?;
    let bytes = serde_json::to_vec(request).map_err(|_| Error::from(Outcome::Malformed))?;
    let exchange = async {
        ipc::write_frame(&mut stream, &bytes, LIMIT).await?;
        ipc::read_frame(&mut stream, LIMIT).await
    };
    let reply = tokio::time::timeout(DEADLINE + Duration::from_secs(5), exchange)
        .await
        .map_err(|_| Error::from(Outcome::TimedOut))?
        // The request may have been carried out: the gateway stopped before it could say so.
        .map_err(|_| Error::from(Outcome::OutcomeUnknown { reason: None }))?;
    serde_json::from_slice(&reply).map_err(|_| Error::from(Outcome::Malformed))
}
