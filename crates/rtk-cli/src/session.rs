//! How `rtk` and `rtk-mcp` reach the daemon of an installation, and as which of its agents (PRD
//! §4.9, §17.5): the one that is running for this account, or one started for the caller alone.

use crate::{DaemonLease, SurfaceClient, SurfaceError};
use rtk_types::{HasOutcome as _, Outcome};
use std::{path::Path, time::Duration};

/// How often a shared daemon is started before its failure stands, and how long the daemon that
/// may hold the installation is waited for in between.
const STARTS: usize = 3;
const HANDOVER: Duration = Duration::from_secs(3);

/// The agent of the installation a caller acts as.
#[derive(Clone, Copy, Debug)]
pub struct Agent<'a> {
    pub name: &'a str,
    /// Add it to the installation when it has none of this name.
    pub create: bool,
}

/// A client of the daemon that shares `state` with this account, if one is running.
async fn running(state: &Path) -> Option<SurfaceClient> {
    let token = rtkd_core::api::shared_token(state)?;
    let socket = state.join("api").join("rtkd.sock");
    // The file outlives a daemon that was killed; its socket does not answer.
    rtk_ipc::connect_stream(&socket).await.ok()?;
    Some(SurfaceClient::new(
        socket,
        rtk_ipc::current_user_id(),
        token.as_str(),
    ))
}

/// Reach the daemon of the installation at `state` as `agent`, or as the installation's first
/// agent. `start` starts one when none is running; the lease then ends it with the caller, who
/// may `share` it with this account's other commands meanwhile.
pub async fn connect(
    state: &Path,
    agent: Option<Agent<'_>>,
    start: bool,
    share: bool,
) -> Result<(SurfaceClient, Option<DaemonLease>), SurfaceError> {
    let (client, lease) = match running(state).await {
        Some(client) => (client, None),
        None if share => start_shared(state).await?,
        None if start => {
            let lease = DaemonLease::start_owned(state, false).await?;
            (lease.client().clone(), Some(lease))
        }
        None => return Err(SurfaceError::NoDaemon),
    };
    let Some(agent) = agent else {
        return Ok((client, lease));
    };
    match act_as(&client, agent).await {
        Ok(client) => Ok((client, lease)),
        Err(error) => {
            if let Some(lease) = lease {
                lease.shutdown().await;
            }
            Err(error)
        }
    }
}

/// Start a daemon for the whole installation, or join the one another program starts meanwhile.
/// A daemon also fails to start while the one before it is still stopping.
async fn start_shared(state: &Path) -> Result<(SurfaceClient, Option<DaemonLease>), SurfaceError> {
    let mut starts = 0;
    loop {
        match DaemonLease::start_owned(state, true).await {
            Ok(lease) => return Ok((lease.client().clone(), Some(lease))),
            Err(SurfaceError::DaemonEnded) => starts += 1,
            Err(error) => return Err(error),
        }
        let joined = tokio::time::timeout(HANDOVER, async {
            loop {
                if let Some(client) = running(state).await {
                    return client;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        match joined {
            Ok(client) => return Ok((client, None)),
            Err(_) if starts < STARTS => {}
            Err(_) => return Err(SurfaceError::DaemonEnded),
        }
    }
}

async fn act_as(owner: &SurfaceClient, agent: Agent<'_>) -> Result<SurfaceClient, SurfaceError> {
    let token = rtk_ipc::BearerToken::from_authorization(owner.authorization.clone())
        .map_err(|_| SurfaceError::Authentication)?;
    let credential = rtkd_core::api::named_local_agent(
        &owner.socket,
        owner.expected_uid,
        &token,
        agent.name,
        agent.create,
    )
    .await
    .map_err(|error| match error.outcome() {
        Outcome::NotFound => SurfaceError::NoAgent,
        Outcome::Malformed => SurfaceError::Malformed,
        Outcome::PolicyDenied => SurfaceError::Authentication,
        _ => SurfaceError::TargetUnavailable,
    })?;
    Ok(SurfaceClient::new(
        &owner.socket,
        owner.expected_uid,
        credential.authorization.as_str(),
    ))
}
