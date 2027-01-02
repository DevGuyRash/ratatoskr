//! What a device says about a recovery of its principal without a broker session (PRD §4.6): one that
//! the recovered device removed, whose sessions the broker ended, and the person's own device, which
//! reads no broker. The broker takes an objection from every device the principal had immediately
//! before the recovery, until its 72 hours are over, and from the one that holds the controllers in
//! force the removal of a recovered device somebody objected to.

use crate::{
    Error, Result, endpoint::EndpointRuntime, ops::domain, second_device,
    secret_confirmation::DeviceInput,
};
use rtk_broker::wire::{IdentityLogEntry, RecoveryAppeal, RecoveryRead};
use rtk_identity::{RecoveryEventKind, RecoveryRecord, RecoveryState};
use rtk_proto::Signed;
use rtk_types::{HasOutcome, Outcome, ProposalId, Timestamp};
use std::path::Path;

/// The most pages one read takes: what the broker answers one address in a minute leaves room for the
/// objection after it.
const MAX_PAGES: usize = 32;

/// Post `appeal` to the broker of `runtime`, and take on what it answers: each entry with the
/// broker's receipt. Returns the journal position of the last one.
async fn post(runtime: &EndpointRuntime, appeal: RecoveryAppeal) -> Result<Option<u64>> {
    let provision = runtime.broker_provision().await?;
    let url = provision
        .endpoint
        .strip_prefix("wss://")
        .and_then(|url| url.strip_suffix("/v1/ws"))
        .map(|host| format!("https://{host}/v1/recovery"))
        .ok_or_else(|| Error::malformed("broker endpoint"))?;
    let destination = rtk_net::Destination::parse(&url).map_err(domain)?;
    let network = crate::endpoint::pinned_network(
        &destination,
        provision.ca.clone(),
        provision.addresses.clone(),
        None,
    )?;
    let request = rtk_net::HttpRequest::new(
        http::Method::POST,
        destination,
        rtk_codec::to_vec(&appeal).map_err(domain)?.into(),
    );
    let limits = rtk_net::Limits {
        request_bytes: 4_096,
        response_bytes: 1024 * 1024,
        ..Default::default()
    };
    let response = network
        .send(request, limits, rtk_net::SendProgress::default())
        .await
        .map_err(domain)?;
    let refused = |outcome| Error::refused(outcome, "the broker took nothing about a recovery");
    match response.status {
        http::StatusCode::OK => {}
        http::StatusCode::NOT_FOUND => return Err(refused(Outcome::NotFound)),
        http::StatusCode::GONE => {
            return Err(Error::refused(
                Outcome::PolicyInputStale,
                "the time to object to this recovery is over, and the objection counts for nothing",
            ));
        }
        http::StatusCode::TOO_MANY_REQUESTS => return Err(refused(Outcome::Overloaded)),
        _ => return Err(refused(Outcome::TargetUnavailable)),
    }
    let entries: Vec<IdentityLogEntry> =
        rtk_codec::from_slice(&response.body).map_err(|_| Error::malformed("broker answer"))?;
    let last = entries.last().map(|entry| entry.receipt.statement.position);
    let notices = entries
        .into_iter()
        .map(|entry| rtk_sdk::IdentityNotice {
            receipt: entry.receipt,
            event: entry.event,
        })
        .collect();
    runtime
        .endpoint()
        .take_identity_notices(notices)
        .await
        .map_err(domain)?;
    Ok(last)
}

/// Learn of the recoveries this device can object to. Returns whether that was everything: a read
/// that stops before the end goes on there the next time.
pub(crate) async fn read(runtime: &EndpointRuntime) -> Result<bool> {
    let principal = principal(runtime).await?;
    let key = second_device::device_key(runtime)?;
    let endpoint = runtime.endpoint();
    let mut after = endpoint.appeal_read_through().await.map_err(domain)?;
    for _ in 0..MAX_PAGES {
        let read = RecoveryRead {
            principal,
            after,
            at: endpoint.now(),
        };
        let read = Signed::sign(read, &key).map_err(domain)?;
        let last = post(runtime, RecoveryAppeal::Read(read)).await?;
        let more = last.filter(|last| *last > after);
        after = more.unwrap_or(0);
        endpoint
            .set_appeal_read_through(after)
            .await
            .map_err(domain)?;
        if more.is_none() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn unfinished() -> Error {
    Error::refused(
        Outcome::Overloaded,
        "the history of this identity is long and was not read to its end; run this again in a minute, and it goes on from there",
    )
}

/// Object to the recovery shown under `proposal`, after `read` ended so and the journal refused the
/// objection with `refusal`. What this device knows of already it can object to, however that went.
/// Where `proposal` is no recovery, the refusal stands.
pub(crate) async fn object(
    runtime: &EndpointRuntime,
    proposal: ProposalId,
    read: Result<bool>,
    refusal: Error,
) -> Result<()> {
    let known = open(runtime).await?;
    if !known
        .iter()
        .any(|(record, _)| self::proposal(record) == Some(proposal))
    {
        return Err(match read {
            Ok(false) => unfinished(),
            _ => refusal,
        });
    }
    let objection = runtime
        .endpoint()
        .objection(proposal)
        .await
        .map_err(domain)?;
    post(runtime, RecoveryAppeal::Object(objection)).await?;
    Ok(())
}

async fn principal(runtime: &EndpointRuntime) -> Result<rtk_types::PrincipalId> {
    let identity = runtime.endpoint().identity().await.map_err(domain)?;
    Ok(identity.certificate.statement.principal)
}

/// Whether a refused session can be the work of a recovered device, and is worth asking about.
pub(crate) fn may_be_removed(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::PolicyDenied | Outcome::NotAdmitted | Outcome::TargetUnavailable
    )
}

/// The recoveries of this device's principal by its code that others made, with until when each can
/// be objected to; none for those that ended.
pub(crate) async fn open(runtime: &EndpointRuntime) -> Result<Vec<(RecoveryRecord, Timestamp)>> {
    let state = runtime
        .endpoint()
        .identity_events(principal(runtime).await?)
        .await
        .map_err(domain)?;
    Ok(state
        .recoveries
        .into_iter()
        .filter(|record| {
            let announced = &record.announcement.statement;
            announced.kind == RecoveryEventKind::RecoveredWithRecoveryKey
                && announced.device != Some(runtime.device())
        })
        .filter_map(|record| match record.state {
            RecoveryState::WindowOpen { until } => Some((record, until)),
            _ => None,
        })
        .collect())
}

/// The proposal a recovery is shown and objected to under.
pub(crate) fn proposal(record: &RecoveryRecord) -> Option<ProposalId> {
    let digest = record.event.as_ref()?.digest().ok()?;
    Some(rtk_sdk::proposal_id(&digest))
}

/// What this daemon's person is told about each open recovery, with the command that objects.
pub(crate) async fn notices(runtime: &EndpointRuntime) -> Vec<rtk_api::dto::Expiring> {
    let how = if runtime.is_installed() {
        if cfg!(windows) {
            "in an elevated command prompt, `\"%ProgramFiles%\\Ratatoskr\\rtkd.exe\" device object --service NAME --proposal"
        } else {
            "as root, `/opt/ratatoskr/rtkd device object --service NAME --proposal"
        }
    } else {
        "`rtk controller object --args '{\"proposal\": \"ID\"}'` with ID"
    };
    open(runtime)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(record, until)| {
            let proposal = proposal(&record)?;
            let device = record.announcement.statement.device?;
            Some(rtk_api::dto::Expiring {
                principal: record.announcement.statement.principal,
                what: rtk_api::dto::ExpiringThing::RecoveryObjection,
                expires: until,
                lapsed: false,
                remedy: format!(
                    "somebody recovered this identity with its recovery code, on device {device}. If that was not you, object, also if this device was removed since: {how} {proposal}{}, or `rtkd recovery object` on your own device",
                    if runtime.is_installed() { "`" } else { "" }
                ),
            })
        })
        .collect()
}

/// When the caller only has a digest, refer to the notice that has the controller set (§12.9).
pub(crate) const STATEMENT_OBJECTION: &str = "Check `rtk daemon status` for the deadline and who can object. Use `rtk controller object` on an active device only when the notice offers it.";

/// What this daemon's person is told about each signed decision of this principal that waits for
/// objections (§12.9), with the command that objects. The window protects nobody who isn't told.
pub(crate) async fn waiting(runtime: &EndpointRuntime) -> Vec<rtk_api::dto::Expiring> {
    use rtk_proto::ControllerStatementBody as Body;
    let Ok(state) = runtime.endpoint().identity_state().await else {
        return Vec::new();
    };
    state
        .pending()
        .filter_map(|record| {
            let rtk_identity::StatementState::Pending(change) = &record.state else {
                return None;
            };
            let what = match &record.statement.statement.body {
                Body::ControllerChange { .. } => "a change of the keys that decide for this identity",
                Body::RoleBinding(_) => "another key that may act for this identity",
                Body::Reveal { .. } | Body::RevealAllow { .. } => "showing a secret in plain",
                _ => "a decision of this identity's controllers",
            };
            let lapsed = runtime.endpoint().now() >= change.window_ends;
            let proposal = rtk_sdk::proposal_id(&change.digest);
            let remedy = if lapsed {
                rtk_env::note!(
                    Debug,
                    rtk_env::log::Step::Journal,
                    "objection deadline reached without a complete journal read, decision still unknown"
                );
                format!("whether {what} ({proposal}) took effect is unknown. Reconnect and check `rtk security controller`")
            } else if state.controller_set.as_ref().is_some_and(rtk_proto::ControllerSet::is_single_key) {
                format!(
                    "{what} is pending. With one controller key, only the identity authority can object. If you did not decide this, ask it to veto proposal {proposal} before {}.",
                    change.window_ends.rfc3339()
                )
            } else {
                format!(
                    "{what} is pending. If you did not decide that, object from an active device before {} with `rtk controller object --args '{{\"proposal\": \"{proposal}\"}}'`",
                    change.window_ends.rfc3339()
                )
            };
            Some(rtk_api::dto::Expiring {
                principal: change.principal,
                what: rtk_api::dto::ExpiringThing::StatementObjection,
                expires: change.window_ends,
                lapsed,
                remedy,
            })
        })
        .collect()
}

/// On a person's own device: show the recoveries of its principal, object to them once the person
/// confirmed that, and with `remove` take the devices out that they brought. That needs the
/// controllers in force, and settles the contest.
pub async fn object_here(state: &Path, remove: bool) -> Result<()> {
    let runtime = second_device::second_device(state).await?;
    let complete = match read(&runtime).await {
        Ok(complete) => complete,
        // The broker knows of none.
        Err(error) if error.outcome() == Outcome::NotFound => true,
        Err(error) if error.outcome() == Outcome::Overloaded => false,
        Err(error) => return Err(error),
    };
    let endpoint = runtime.endpoint();
    let mut input = DeviceInput::stdin();
    let mut objected = Vec::new();
    for (record, until) in open(&runtime).await? {
        let (Some(proposal), Some(device)) =
            (proposal(&record), record.announcement.statement.device)
        else {
            continue;
        };
        let left = until.saturating_since(endpoint.now()).as_millis();
        let objects_until = tokio::time::Instant::now() + std::time::Duration::from_millis(left);
        input
            .confirmed_by_human(objects_until, |code| {
                second_device::print(&serde_json::json!({
                    "rendered": format!(
                        "Somebody recovered this identity with its recovery code, on device {device}. If that was not you, confirm that you object. Its keys then never become your controllers, and it removes and links no device any more. You can object until {}.",
                        until.rfc3339(),
                    ),
                    "code": code,
                }))
            })
            .await?;
        let objection = endpoint.objection(proposal).await.map_err(domain)?;
        post(&runtime, RecoveryAppeal::Object(objection)).await?;
        objected.push(device);
    }
    let contested: Vec<_> = endpoint
        .identity_events(principal(&runtime).await?)
        .await
        .map_err(domain)?
        .contests
        .into_iter()
        .filter(|contest| remove && contest.settled.is_none())
        .map(|contest| contest.device)
        .collect();
    let mut removed = Vec::new();
    for device in contested {
        input
            .confirmed_by_human(None, |code| {
                second_device::print(&serde_json::json!({
                    "rendered": format!(
                        "Remove device {device}, which that recovery brought. This device decides for you, so that settles it, and the recovery code of that recovery is void. No command makes another one yet: without a code, losing every device is final.",
                    ),
                    "code": code,
                }))
            })
            .await?;
        let removal = endpoint.sign_device_removal(device).await.map_err(domain)?;
        let credential = Box::new(endpoint.identity().await.map_err(domain)?.credential);
        let appeal = RecoveryAppeal::Remove {
            removal,
            credential,
        };
        post(&runtime, appeal).await?;
        removed.push(device);
    }
    second_device::print(&serde_json::json!({ "objected": objected, "removed": removed }))?;
    if complete { Ok(()) } else { Err(unfinished()) }
}
