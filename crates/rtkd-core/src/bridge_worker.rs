//! The attaching principal's background work for bridges (PRD §17.6, §4.3, §12.9).
//!
//! A bounded task visits the endpoint's attachments: it admits a bridge that has answered its
//! invitation, announces the attachment once the bridge can read it, and keeps every author's
//! published consent in line with the bridges their own manifest opts into. A fault in one
//! attachment or space is logged and never stops the pass, the daemon or another attachment.
use crate::{Error, Result, ops::DispatchContext, ops::bridge::enabled};
use rtk_bridges::{attach, principal, registration::Registration};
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
            tracing::debug!(outcome = %error.outcome(), "bridge pass skipped");
        }
    }
}

/// One pass: admission and announcement of this principal's attachments, then consent.
pub async fn pass(context: &Arc<DispatchContext>, stop: &CancellationToken) -> Result<()> {
    let runtime = context.endpoint()?;
    let client = runtime.sequencer().await?;
    let endpoint = runtime.endpoint();
    let store = enabled::store(context)?;
    let kt = runtime.kt_reader().await.ok();
    {
        let _changes = enabled::CHANGES.lock().await;
        let mut records = enabled::records(context).await?;
        let mut changed = false;
        for record in records
            .iter_mut()
            .filter(|record| record.owner == runtime.principal() && !record.removed)
        {
            if stop.is_cancelled() {
                break;
            }
            let id = record.view.registration;
            if !record.admitted {
                match attach::admit_offers(
                    endpoint,
                    &client,
                    kt.as_ref(),
                    &store,
                    record.view.space,
                )
                .await
                {
                    Ok(admitted) if admitted.contains(&id) => {
                        record.admitted = true;
                        changed = true;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(outcome = %error.0, "bridge admission pass failed");
                    }
                }
            }
            if record.admitted && !record.announced {
                let announced = async {
                    let registration = Registration::open(store.clone(), id).await?;
                    // Read first: whoever joins while it goes out is told again.
                    let told = endpoint
                        .member_devices(record.view.space)
                        .await
                        .map_err(|error| rtk_bridges::Error(error.outcome()))?;
                    attach::publish(endpoint, &client, &registration).await?;
                    Ok::<_, rtk_bridges::Error>(told)
                }
                .await;
                match announced {
                    Ok(told) => {
                        record.announced = true;
                        record.told = told;
                        changed = true;
                    }
                    Err(error) => {
                        tracing::warn!(outcome = %error.0, "bridge announcement failed");
                    }
                }
            }
            // Who joined since cannot read it, and would take the bridge for a member that
            // imitates one.
            if record.announced {
                let said = async {
                    let space = record.view.space;
                    let members = endpoint.member_devices(space).await?;
                    if members.is_subset(&record.told) {
                        return Ok(None);
                    }
                    endpoint.repeat_bridge_announcement(space, id).await?;
                    Ok::<_, rtk_sdk::SdkError>(Some(members))
                };
                match said.await {
                    Ok(None) => {}
                    Ok(Some(members)) => {
                        record.told = members;
                        changed = true;
                    }
                    Err(error) => {
                        tracing::debug!(outcome = %error.outcome(), "bridge announcement not repeated");
                    }
                }
            }
        }
        if changed {
            enabled::save(context, &records).await?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
        }
    }
    // Every author, attached or not, publishes what their own manifest opts into.
    for space in endpoint.spaces().await.map_err(domain)? {
        if stop.is_cancelled() {
            break;
        }
        let views = match enabled::visible(&runtime, Some(space)).await {
            Ok(views) => views,
            Err(error) => {
                tracing::debug!(outcome = %error.outcome(), "bridge attachments not readable");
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
                    tracing::warn!(outcome = %error.0, "bridged pair invitations not served");
                }
            }
        }
        let candidates = views.iter().map(enabled::candidate).collect();
        match endpoint.sync_bridge_consent(space, candidates).await {
            Ok(Some(_)) => client.flush(),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(outcome = %error.outcome(), "bridge consent not published");
            }
        }
    }
    Ok(())
}

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "bridge worker")
}
