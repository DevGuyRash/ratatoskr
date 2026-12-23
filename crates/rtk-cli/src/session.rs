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
    /// The invitation it enrolls with, where the installation belongs to an organization somebody
    /// else runs.
    pub ticket: Option<&'a str>,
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

/// How to start a daemon when none is running. The caller's lease ends it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Start {
    /// Let this account's other commands use it meanwhile.
    pub share: bool,
    /// Found a new installation as a person instead of an agent.
    pub person: bool,
}

/// Reach the daemon of the installation at `state` as `agent`, or as the installation's first
/// principal, starting one as `start` says when none is running.
pub async fn connect(
    state: &Path,
    agent: Option<Agent<'_>>,
    start: Option<Start>,
) -> Result<(SurfaceClient, Option<DaemonLease>), SurfaceError> {
    let (client, lease) = match (running(state).await, start) {
        (Some(client), _) => (client, None),
        (None, Some(start)) if start.share => start_shared(state, start).await?,
        (None, Some(start)) => {
            let lease = DaemonLease::start_owned(state, start).await?;
            (lease.client().clone(), Some(lease))
        }
        (None, None) => return Err(SurfaceError::NoDaemon),
    };
    let Some(agent) = agent else {
        return Ok((client, lease));
    };
    let acting = act_as(&client, agent);
    let acting = async {
        match agent.create {
            true => crate::patiently("The agent is being added", acting).await,
            false => acting.await,
        }
    };
    match acting.await {
        Ok(client) => Ok((client, lease)),
        Err(error) => {
            let mut lease = lease;
            let error = unanswered(&client, &mut lease, error).await;
            if let Some(lease) = lease {
                lease.shutdown().await;
            }
            Err(error)
        }
    }
}

/// Start a daemon for the whole installation, or join the one another program starts meanwhile.
/// A daemon also fails to start while the one before it is still stopping.
async fn start_shared(
    state: &Path,
    start: Start,
) -> Result<(SurfaceClient, Option<DaemonLease>), SurfaceError> {
    let mut starts = 0;
    loop {
        match DaemonLease::start_owned(state, start).await {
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

/// What became of a request that brought `error` instead of an answer: whether its daemon is still
/// there is the first thing its person needs to know.
pub(crate) async fn unanswered(
    client: &SurfaceClient,
    lease: &mut Option<DaemonLease>,
    error: SurfaceError,
) -> SurfaceError {
    if !matches!(
        error,
        SurfaceError::OutcomeUnknown | SurfaceError::TargetUnavailable
    ) {
        return error;
    }
    if let Some(lease) = lease {
        // Its connection closes a moment before the process is gone.
        let ended = tokio::time::timeout(Duration::from_secs(1), lease.ended()).await;
        return ended.map_or(error, |()| SurfaceError::DaemonDied);
    }
    if let Ok((socket, _)) = client.socket()
        && rtk_ipc::connect_stream(socket).await.is_err()
    {
        return SurfaceError::DaemonStopped;
    }
    error
}

/// What a person decided in this shell, or asks to be shown.
pub(crate) enum Decision {
    /// About a pending proposal (`rtk confirm`).
    Proposal {
        proposal: rtk_types::ProposalId,
        answer: rtkd_core::ceremony::ShellDecision,
    },
    /// About what the principal accepts (`rtk consent review`, `rtk consent block`).
    Consent(rtkd_core::consent::Request),
}

/// Show the pending decision, or carry out the answer (§20.1).
pub(crate) async fn decide(
    client: &SurfaceClient,
    decision: Decision,
) -> Result<serde_json::Value, SurfaceError> {
    let token = rtk_ipc::BearerToken::from_authorization(client.authorization.clone())
        .map_err(|_| SurfaceError::Authentication)?;
    let (socket, uid) = client.socket()?;
    match decision {
        Decision::Proposal { proposal, answer } => {
            rtkd_core::api::decide_locally(socket, uid, &token, proposal, &answer).await
        }
        Decision::Consent(request) => {
            rtkd_core::api::consent_locally(socket, uid, &token, &request).await
        }
    }
    .map_err(|error| match error.outcome() {
        Outcome::PolicyDenied => SurfaceError::Authentication,
        Outcome::TargetUnavailable => SurfaceError::TargetUnavailable,
        _ => SurfaceError::OutcomeUnknown,
    })
}

async fn act_as(owner: &SurfaceClient, agent: Agent<'_>) -> Result<SurfaceClient, SurfaceError> {
    let token = rtk_ipc::BearerToken::from_authorization(owner.authorization.clone())
        .map_err(|_| SurfaceError::Authentication)?;
    let (path, uid) = owner.socket()?;
    let credential = rtkd_core::api::named_local_agent(
        path,
        uid,
        &token,
        agent.name,
        agent.create,
        agent.ticket,
    )
    .await
    .map_err(|error| match (error.agents(), error.outcome()) {
        (Some(reason), _) => SurfaceError::AgentsOff(reason.to_owned()),
        (None, outcome) => match outcome {
            Outcome::NotFound => SurfaceError::NoAgent,
            Outcome::NotAdmitted if agent.ticket.is_some() => SurfaceError::Invitation,
            Outcome::NotAdmitted => SurfaceError::NotFounder,
            Outcome::Malformed => SurfaceError::Malformed,
            Outcome::PolicyDenied => SurfaceError::Authentication,
            _ if agent.ticket.is_some() => SurfaceError::Unanswered,
            // It goes on where it stopped when it is asked again.
            Outcome::TimedOut => SurfaceError::TimedOut,
            _ => SurfaceError::TargetUnavailable,
        },
    })?;
    Ok(SurfaceClient::new(
        path,
        uid,
        credential.authorization.as_str(),
    ))
}
