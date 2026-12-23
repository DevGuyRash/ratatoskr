//! Tier F (PRD §11.6, §17.1): keeps an agent's directory in step with its inbox. A verified
//! message is written once and removed when it is acknowledged, burned or gone.
//!
//! Writing a file proves no reading: the receipt is `dispatch-attempted` through tier F, and
//! only the agent's own acknowledgment says more. A message that may be read a limited number
//! of times is not written, because a file can be read any number of times.
use super::{Agent, TICK, briefing, domain};
use crate::ops::DispatchContext;
use crate::{Error, Result};
use rtk_adapters::file_drop::FileDrop;
use rtk_sdk::InboxState;
use rtk_types::{HasOutcome, Outcome, WakeTier};
use rtk_wake::NotificationFlags;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// The most messages the directory holds; more wait in the inbox.
const MAX_FILES: usize = 256;

pub(super) async fn run(context: Arc<DispatchContext>, agent: Agent, stop: CancellationToken) {
    let Some(directory) = agent.config.file_drop.clone() else {
        return;
    };
    let mut changes = agent.runtime.endpoint().changes();
    let principal = agent.runtime.principal();
    loop {
        changes.mark_unchanged();
        let (messages, outcome) = match pass(&agent, &directory).await {
            Ok(messages) => (messages, None),
            Err(error) => {
                tracing::warn!(outcome = %error.outcome(), "file drop is behind its inbox");
                (0, Some(error.outcome()))
            }
        };
        let view = rtk_api::dto::FileDropView {
            directory: directory.display().to_string(),
            messages: u32::try_from(messages).unwrap_or(u32::MAX),
            outcome,
            protection: protection(&directory, &agent),
        };
        context
            .lifecycle
            .adapters
            .update(principal, |adapter| adapter.file_drop = Some(view));
        tokio::select! {
            () = stop.cancelled() => return,
            _ = changes.changed() => {}
            () = tokio::time::sleep(TICK) => {}
        }
    }
}

/// Bring the directory in step. The number of messages it holds.
async fn pass(agent: &Agent, directory: &Path) -> Result<usize> {
    let endpoint = agent.runtime.endpoint();
    let path = directory.to_owned();
    let drop = blocking(move || FileDrop::open(&path)).await?;
    let unread = endpoint.unacknowledged(MAX_FILES).await.map_err(domain)?;
    let wanted: BTreeSet<_> = unread.iter().map(|unread| unread.entry.message).collect();
    let (drop, held) = blocking(move || {
        let mut held = BTreeSet::new();
        for path in drop.records()? {
            let record = FileDrop::read(&path)?;
            if wanted.contains(&record.message) {
                held.insert(record.message);
            } else {
                drop.remove(&record.message)?;
            }
        }
        Ok((drop, held))
    })
    .await?;
    let mut drop = drop;
    let mut messages = held.len();
    let activates = agent.config.command.is_some();
    for unread in unread {
        let entry = unread.entry;
        // An activated agent's wakes are taken by its next run; its file follows.
        if held.contains(&entry.message)
            || unread.limited_views
            || (activates && entry.state == InboxState::Pending)
        {
            continue;
        }
        let dispatched = match endpoint.dispatch(entry.message).await {
            Ok(dispatched) => dispatched,
            // Held, burned or paused: it is not this agent's to read now.
            Err(error)
                if matches!(
                    error.outcome(),
                    Outcome::PolicyDenied
                        | Outcome::BurnedBeforeDelivery
                        | Outcome::ViewConsumedUnconfirmed
                        | Outcome::NotVisible
                        | Outcome::BundleStale
                        | Outcome::OfflineStale
                        | Outcome::Failed
                ) =>
            {
                continue;
            }
            Err(error) => return Err(domain(error)),
        };
        let Some(content) = briefing::content(&agent.runtime, entry.message).await? else {
            continue;
        };
        let flags = NotificationFlags {
            mentioned: entry.mentioned,
            replied_to: entry.replied_to,
        };
        drop = blocking(move || {
            drop.write_as(
                &dispatched.message_value,
                dispatched.sender,
                content.text,
                flags,
            )?;
            Ok(drop)
        })
        .await?;
        endpoint
            .dispatch_attempted(entry.message, WakeTier::F)
            .await
            .map_err(domain)?;
        messages += 1;
    }
    Ok(messages)
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> std::result::Result<T, rtk_adapters::AdapterError> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "file drop task"))?
        .map_err(domain)
}

/// What the directory's permissions exclude, and whom they cannot (§11.6: the limit is stated).
fn protection(directory: &Path, agent: &Agent) -> String {
    let own_account = agent.config.command.is_some() && !agent.config.confined;
    #[cfg(unix)]
    let shared = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(directory).is_ok_and(|metadata| metadata.mode() & 0o050 == 0o050)
    };
    #[cfg(not(unix))]
    let shared = {
        let _ = directory;
        false
    };
    if own_account || !shared {
        "Another account cannot add or change files here. The agent uses the daemon's own \
         account, so these permissions do not stop the agent, or anything else that account \
         runs, from changing them."
            .into()
    } else {
        "Only the daemon's account can add or change files here. The directory's group can read \
         them. This holds for an agent that runs under another account."
            .into()
    }
}
