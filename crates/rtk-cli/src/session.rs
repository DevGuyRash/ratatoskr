//! How `rtk` and `rtk-mcp` reach the daemon of an installation, and as which of its agents (PRD
//! §4.9, §17.5): the one that is running for this account, or one started for the caller alone.

use crate::{DaemonLease, SurfaceClient, SurfaceError};
use rtk_types::{HasOutcome as _, Outcome};
use rtkd_core::supervisor::START_PATIENCE;
use std::{path::Path, time::Duration};

/// How often a shared daemon is started before its failure stands, and how long the daemon that
/// may hold the installation is waited for in between.
const STARTS: usize = 3;
const HANDOVER: Duration = Duration::from_secs(3);
/// How long a daemon that is up and shares its access with nobody is given to end.
const UNSHARED: Duration = Duration::from_secs(30);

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
        (None, Some(start)) => start_or_join(state, start).await?,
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

/// Whether a daemon holds the installation at `state`: it keeps these files locked from early in
/// its start until it ends.
fn held(state: &Path) -> bool {
    ["endpoint", "custodian"].iter().any(|part| {
        match std::fs::File::open(state.join(part).join("keys.rce.lock")) {
            Ok(file) => matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            // Windows opens no file that another process holds alone.
            Err(error) => cfg!(windows) && error.kind() != std::io::ErrorKind::NotFound,
        }
    })
}

/// Start a daemon, or join the one another program started, which may still be on its way. A
/// daemon also fails to start while the one before it is still stopping. Whoever interrupts this
/// ends it at every point, between two starts too.
async fn start_or_join(
    state: &Path,
    start: Start,
) -> Result<(SurfaceClient, Option<DaemonLease>), SurfaceError> {
    // A daemon that is starting is stopped and waited for where it is started, so what is
    // interrupted here is only the waiting.
    let mut stop = crate::Stop::listen().map_err(|_| SurfaceError::Startup)?;
    let mut starts = 0;
    let mut why;
    let begun = std::time::Instant::now();
    loop {
        // Two daemons cannot have one installation: the one that is there is waited for.
        if held(state) {
            let socket = state.join("api").join("rtkd.sock");
            let other = async {
                let mut answers: Option<std::time::Instant> = None;
                while held(state) {
                    if let Some(client) = running(state).await {
                        return Ok(Some(client));
                    }
                    // One that serves a single command ends soon. One that stays and shares its
                    // access with nobody is not for this command.
                    if answers.is_none() && rtk_ipc::connect_stream(&socket).await.is_ok() {
                        answers = Some(std::time::Instant::now());
                    }
                    if answers.is_some_and(|since| since.elapsed() > UNSHARED)
                        || begun.elapsed() > START_PATIENCE
                    {
                        return Err(SurfaceError::DaemonEnded(None));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Ok(None)
            };
            let other = tokio::select! {
                other = crate::patiently("Another daemon has this installation", other) => other?,
                () = stop.asked() => return Err(SurfaceError::Startup),
            };
            if let Some(client) = other {
                return Ok((client, None));
            }
        }
        match DaemonLease::start_owned(state, start).await {
            Ok(lease) => return Ok((lease.client().clone(), Some(lease))),
            Err(SurfaceError::DaemonEnded(words)) => {
                starts += 1;
                why = words;
            }
            Err(error) => return Err(error),
        }
        // Another one may have come first and not hold the installation yet.
        let joining = tokio::time::timeout(HANDOVER, async {
            loop {
                if let Some(client) = running(state).await {
                    return Some(client);
                }
                if held(state) {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let joined = tokio::select! {
            joined = joining => joined,
            () = stop.asked() => return Err(SurfaceError::Startup),
        };
        match joined {
            Ok(Some(client)) => return Ok((client, None)),
            Ok(None) if begun.elapsed() < START_PATIENCE => {}
            Err(_) if start.share && starts < STARTS => {}
            _ => return Err(SurfaceError::DaemonEnded(why)),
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
        // Where nobody took the request, nothing of it was carried out.
        return match error {
            SurfaceError::OutcomeUnknown => SurfaceError::DaemonStopped,
            _ => SurfaceError::DaemonAway,
        };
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
    /// About a pending proposal, by touching a security key (`rtk confirm --security-key`).
    Touch {
        proposal: rtk_types::ProposalId,
        /// The proposal itself, where it does not wait at this daemon.
        given: Option<Box<rtk_api::dto::Rce<rtk_proto::Proposal>>>,
        devices: Vec<String>,
        decline: bool,
    },
    DeviceCode {
        devices: Vec<String>,
        ticket: String,
        selection: serde_json::Value,
    },
    /// Which security keys decide (`rtk enroll --security-key`).
    Keys {
        devices: Vec<String>,
        lost: Option<rtk_proto::ControllerKeyId>,
    },
    /// About what the principal accepts (`rtk consent review`, `block`, `widen`, `allow-pull`).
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
        Decision::Touch {
            proposal,
            given,
            devices,
            decline,
        } => {
            use rtkd_core::{ceremony, security_key};
            let ask = async |key| {
                let answer = ceremony::ShellDecision {
                    code: None,
                    decline,
                    key: Some(key),
                    given: given.as_deref().cloned(),
                };
                rtkd_core::api::decide_locally(socket, uid, &token, proposal, &answer).await
            };
            let said = ask(ceremony::KeyAnswer::Show).await;
            by_key(rtk_api::OperationId::Confirm, Some(proposal), async {
                let said = said?;
                let Ok(shown) = serde_json::from_value(said.clone()) else {
                    // It says itself why there is nothing to decide.
                    return Ok(said);
                };
                match security_key::answer(&shown, &devices, decline)? {
                    security_key::Answered::Decided(touched) => {
                        ask(ceremony::KeyAnswer::Touched(touched)).await
                    }
                    security_key::Answered::Statement(signed) => {
                        rtkd_core::api::signed_statement(&signed)
                    }
                }
            })
            .await
        }
        Decision::DeviceCode {
            devices,
            ticket,
            selection,
        } => {
            by_key(
                rtk_api::OperationId::Enroll,
                None,
                rtkd_core::api::approve_by_key(socket, uid, &token, &devices, &ticket, selection),
            )
            .await
        }
        Decision::Keys { devices, lost } => {
            by_key(
                rtk_api::OperationId::Enroll,
                None,
                rtkd_core::api::enroll_security_keys(socket, uid, &token, &devices, lost),
            )
            .await
        }
    }
    .map_err(|error| match error.outcome() {
        Outcome::PolicyDenied => SurfaceError::Authentication,
        Outcome::TargetUnavailable => SurfaceError::TargetUnavailable,
        _ => SurfaceError::OutcomeUnknown,
    })
}

/// What a security key refused, or the person, is an answer with its reason, like the daemon's. A key
/// that nobody touched leaves `proposal` waiting, and says so where there is one.
async fn by_key(
    operation: rtk_api::OperationId,
    proposal: Option<rtk_types::ProposalId>,
    step: impl Future<Output = rtkd_core::Result<serde_json::Value>>,
) -> rtkd_core::Result<serde_json::Value> {
    step.await.or_else(|error| {
        let outcome = match error.outcome() {
            Outcome::CeremonyRequired if proposal.is_none() => Outcome::Failed,
            outcome => outcome,
        };
        rtkd_core::api::reported(operation, outcome, proposal, error.reason())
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
    .map_err(|error| match error {
        rtkd_core::Error::Agents(reason) => SurfaceError::AgentsOff(reason),
        rtkd_core::Error::Explained { outcome, reason } => {
            SurfaceError::AgentRefused(outcome, reason)
        }
        error => match error.outcome() {
            Outcome::NotFound => SurfaceError::NoAgent,
            Outcome::NotAdmitted if agent.ticket.is_some() => SurfaceError::Invitation,
            Outcome::NotAdmitted => SurfaceError::NotFounder,
            Outcome::Malformed => SurfaceError::Malformed,
            Outcome::PolicyDenied => SurfaceError::Authentication,
            _ if agent.ticket.is_some() => SurfaceError::Unanswered,
            // It goes on where it stopped when it is asked again.
            Outcome::TimedOut => SurfaceError::TimedOut,
            // The daemon took it and was gone before it answered.
            Outcome::OutcomeUnknown { .. } => SurfaceError::OutcomeUnknown,
            _ => SurfaceError::TargetUnavailable,
        },
    })?;
    Ok(SurfaceClient::new(
        path,
        uid,
        credential.authorization.as_str(),
    ))
}
