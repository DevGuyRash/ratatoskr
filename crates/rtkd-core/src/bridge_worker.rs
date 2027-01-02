//! The attaching principal's background work for bridges (PRD §17.6, §4.3, §12.9).
//!
//! A bounded task visits the endpoint's attachments: it admits a bridge that has answered its
//! invitation, announces the attachment once the bridge can read it, brings the authority journal
//! and the space's state together where one of them ended the attachment and the other does not know
//! it, and keeps every author's published consent in line with the bridges their own manifest opts into. A fault in one
//! attachment or space is logged and never stops the pass, the daemon or another attachment.
use crate::{Error, Result, ops::DispatchContext, ops::bridge::enabled};
use rtk_bridges::{attach, principal, registration::Registration};
use rtk_env::log::{Step, note};
use rtk_types::HasOutcome;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// How often attachments are visited.
const TICK: Duration = Duration::from_secs(5);

pub struct BridgeWorker {
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl BridgeWorker {
    pub fn start(context: Arc<DispatchContext>) -> Self {
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(context, stop.clone()));
        Self { stop, task }
    }
    /// Stop admitting passes. A pass in progress finishes its current attachment.
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

async fn run(context: Arc<DispatchContext>, stop: CancellationToken) {
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = ticker.tick() => {}
        }
        if let Err(error) = pass(&context, &stop).await {
            // No endpoint or broker yet is the normal state of a starting daemon.
            note!(
                Debug,
                Step::Bridge,
                "bridge pass skipped; tried again at the next tick",
                outcome = error.outcome(),
                tick = TICK
            );
        }
    }
}

/// One pass: admission and announcement of this principal's attachments, then consent.
pub async fn pass(context: &Arc<DispatchContext>, stop: &CancellationToken) -> Result<()> {
    let runtime = context.endpoint()?;
    let client = runtime.sequencer().await?;
    let endpoint = runtime.endpoint();
    let store = enabled::store(context)?;
    // Only an admission reads the log: an end is told, and consent published, without it.
    let kt = match runtime.kt_reader().await {
        Ok(kt) => Some(kt),
        Err(error) => {
            note!(
                Debug,
                Step::Bridge,
                "key log not readable; no bridge is admitted this pass",
                outcome = error.outcome()
            );
            None
        }
    };
    let announcing = visit(context, &runtime, &client, kt.as_ref(), &store, stop).await?;
    if !announcing.is_empty() {
        // Usually one is sequenced at once. Nobody else waits for it: a person can detach meanwhile.
        let deadline = tokio::time::Instant::now() + TICK;
        for id in announcing {
            let waiting = tokio::time::Instant::now();
            let accepted = client
                .wait_accepted(id, deadline.saturating_duration_since(waiting))
                .await;
            note!(
                Wait,
                Step::Bridge,
                "waited for a bridge announcement to be sequenced",
                limit = deadline.saturating_duration_since(waiting),
                elapsed = waiting.elapsed(),
                accepted = accepted.is_ok()
            );
        }
        visit(context, &runtime, &client, kt.as_ref(), &store, stop).await?;
    }
    // Every author, attached or not, publishes what their own manifest opts into.
    for space in endpoint.spaces().await.map_err(domain)? {
        if stop.is_cancelled() {
            break;
        }
        if let Err(error) = client.confirm_bridge_messages(space).await {
            note!(
                Debug,
                Step::Bridge,
                "bridge attribution awaits current journals",
                space,
                outcome = error.outcome()
            );
        }
        let views = match enabled::visible(&runtime, Some(space)).await {
            Ok(views) => views,
            Err(error) => {
                note!(
                    Warn,
                    Step::Bridge,
                    "bridge attachments of the space not readable; space passed over",
                    space,
                    outcome = error.outcome()
                );
                continue;
            }
        };
        // Platform users who started talking to this principal through an attached bridge: each
        // invitation is judged once by this principal's own consent, an accepted one is answered,
        // and the Welcome of an admitted one is joined (PRD §6.11, §17.6 "Start talking").
        for view in &views {
            match principal::serve_pairs(endpoint, &client, &store, space, view.principal).await {
                Ok(report) => {
                    if !(report.offered.is_empty()
                        && report.declined.is_empty()
                        && report.joined.is_empty())
                    {
                        client.flush();
                        context
                            .changes
                            .send_modify(|value| *value = value.wrapping_add(1));
                    }
                }
                Err(error) => {
                    note!(
                        Warn,
                        Step::Bridge,
                        "bridged pair invitations not served",
                        space,
                        bridge = view.principal,
                        outcome = error.0
                    );
                }
            }
        }
        let candidates = views.iter().map(enabled::candidate).collect();
        match endpoint.sync_bridge_consent(space, candidates).await {
            Ok(Some(_)) => client.flush(),
            Ok(None) => {}
            Err(error) => {
                note!(
                    Warn,
                    Step::Bridge,
                    "bridge consent not published",
                    space,
                    outcome = error.outcome()
                );
            }
        }
    }
    Ok(())
}

/// Bring every attachment of this principal as far as it gets now. Returns the announcements that are
/// on their way.
async fn visit(
    context: &Arc<DispatchContext>,
    runtime: &crate::endpoint::EndpointRuntime,
    client: &rtk_sdk::BrokerClient,
    kt: Option<&rtk_sdk::KtSource>,
    store: &rtk_bridges::store::BridgeStore,
    stop: &CancellationToken,
) -> Result<Vec<rtk_sdk::OutboxId>> {
    let _changes = enabled::CHANGES.lock().await;
    let mut records = enabled::records(context).await?;
    let mut changed = false;
    let mut announcing = Vec::new();
    for record in records
        .iter_mut()
        .filter(|record| record.owner == runtime.principal())
    {
        if stop.is_cancelled() {
            break;
        }
        let before = record.clone();
        if let Err(error) = keep(runtime.endpoint(), client, kt, store, record).await {
            note!(
                Warn,
                Step::Bridge,
                "attachment not brought further this pass",
                space = record.space,
                bridge = record.attachment.bridge,
                announced = record.announced,
                removed = record.removed,
                outcome = error.0
            );
        }
        // What was done before a fault is kept too.
        changed |= *record != before;
        if !record.announced && !record.removed {
            announcing.extend(record.announcing);
        }
    }
    if changed {
        enabled::save(context, &records).await?;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
    }
    Ok(announcing)
}

/// Bring one attachment of this principal as far as it gets now, noting each step in `record`.
async fn keep(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    kt: Option<&rtk_sdk::KtSource>,
    store: &rtk_bridges::store::BridgeStore,
    record: &mut enabled::Record,
) -> rtk_bridges::Result<()> {
    let refused = |error: rtk_sdk::SdkError| rtk_bridges::Error(error.outcome());
    let (space, id) = (record.space, record.id());
    let info = endpoint.space_info(space).await.map_err(refused)?;
    if info.state != rtk_sdk::SpaceState::Active {
        return Ok(());
    }
    // An administrator can remove it in the journal too, and this daemon may have stopped between
    // the journal and its own record.
    if !record.removed {
        let attacher = (record.owner, endpoint.device());
        record.removed = rtk_bridges::bridge::journal_ended(client, space, id, attacher).await?;
    }
    let registration = Registration::open(store.clone(), id).await?;
    if record.removed {
        if enabled::end_in_space(endpoint, record)
            .await
            .map_err(refused)?
        {
            client.flush();
        }
        attach::over(endpoint, &registration).await?;
        take_out(endpoint, client, record).await;
        return Ok(());
    }
    let mut over = None;
    if !record.admitted {
        // Nobody is let in for an attachment that the space would not take. One that this daemon had
        // begun to let in is taken out again.
        if attach::still_approved(endpoint, &registration).await? {
            let driven = attach::drive(endpoint, client, kt, store, &registration).await;
            record.admitted = registration.admitted().await?;
            if let Some(certified) = attach::other_operator(&registration).await? {
                over = Some(match certified.operator {
                    Some(operator) => format!(
                        "The bridge's own certificate says that {operator} operates it, and the approvers were shown somebody else. So the attachment does not count, and nothing was carried over it. Attach the bridge again and name this operator."
                    ),
                    None => NO_OPERATOR.to_owned(),
                });
            } else if !record.admitted {
                return driven.map(drop);
            }
            rtk_env::failpoint!("bridge.worker.admitted")
                .map_err(|_| rtk_bridges::Error(rtk_types::Outcome::TargetUnavailable))?;
        } else {
            over = Some(NOT_TAKEN.to_owned());
        }
    }
    if over.is_none() && !record.announced {
        use rtk_sdk::OutboxStatus::{Accepted, Failed, Held, Queued};
        let status = match record.announcing {
            Some(queued) => endpoint.outbox_status(queued).await.ok(),
            None => None,
        };
        match status {
            Some(Queued | Held(_)) => return Ok(()),
            // The members took it, or judged it void: the space's state says which.
            Some(Accepted { .. }) => record.announced = true,
            Some(Failed(outcome)) if !rtk_bridges::bridge::transient(&outcome) => {
                record.announced = true;
            }
            Some(Failed(_)) | None => {
                record.announcing = Some(attach::announce(endpoint, &registration).await?);
                client.flush();
                return Ok(());
            }
        }
    }
    if over.is_none() && enabled::stands(endpoint, record).await.map_err(refused)? {
        rtk_env::failpoint!("bridge.worker.standing")
            .map_err(|_| rtk_bridges::Error(rtk_types::Outcome::TargetUnavailable))?;
        record.stood = true;
        if !attach::never_came(endpoint, &registration).await? {
            return Ok(());
        }
        // The journal can answer before this endpoint has caught up with
        // the bridge's declaration. A failed read leaves it for the next pass.
        client.read_through(space, TICK).await.map_err(refused)?;
        if attach::has_come(endpoint, &registration).await?
            || endpoint.state_confirmation(space).await.map_err(refused)?
                != rtk_sdk::StateConfirmation::Confirmed
        {
            return Ok(());
        }
        record.stood = false;
        over = Some(NEVER_CAME.to_owned());
    }
    // The journal does not go on naming an attachment that nobody else has. Whoever made it reads
    // why in their list, and attaches anew.
    attach::detach(endpoint, client, &registration).await?;
    record.removed = true;
    let why = if record.stood { ENDED } else { NOT_TAKEN };
    record.withdrawn = Some(over.unwrap_or_else(|| why.into()));
    take_out(endpoint, client, record).await;
    note!(
        Change,
        Step::Bridge,
        "attachment withdrawn",
        from = false,
        to = record.removed,
        space = record.space,
        bridge = record.attachment.bridge,
        stood = record.stood
    );
    Ok(())
}

const ENDED: &str = "This attachment ended by itself: it ran out, you lost the right to attach bridges, or the bridge left the space. Attach the bridge again to go on using it.";
const NO_OPERATOR: &str = "The bridge's own certificate does not say who operates it, and the approvers were shown an operator. So the attachment does not count, and nothing was carried over it. Either attach it again with the operator left empty: then it counts as operated by whoever runs your server. Or give the bridge an identity that names its operator, as one enrolled as a service has, and attach that.";
const NOT_TAKEN: &str = "The space did not take this attachment, and nothing was ever carried over it. Its approval was no longer good by the time the bridge could join, or the bridge was taken out of the space before that. An approval counts for ten minutes, and an approver who left does not count. Ask for it again with the bridge's service running. If the service refuses to join, its own log says why.";
const NEVER_CAME: &str = "The bridge was let into the space, but its service has said nothing there for a day since the attachment was announced. Start the bridge's service and attach it again.";

/// Take the bridge of `record` out again, if it is in for an attachment that ended. Of one that the
/// space never held no other member knows, and the bridge may not have come in to know it itself. What
/// stops that now is tried again with the next pass.
async fn take_out(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    record: &enabled::Record,
) {
    let (space, bridge) = (record.space, record.attachment.bridge);
    if let Err(error) = enabled::remove_ended(endpoint, client, space, bridge).await {
        note!(
            Warn,
            Step::Bridge,
            "a bridge that has to leave stays in the space for now; tried again next pass",
            space,
            bridge,
            outcome = error.outcome()
        );
    }
}

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "bridge worker")
}
