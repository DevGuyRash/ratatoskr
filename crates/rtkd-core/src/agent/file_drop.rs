//! Tier F (PRD §11.6, §17.1): keeps an agent's directory in step with its inbox. A verified
//! message is written once and removed when it is acknowledged, burned or gone.
//!
//! Writing a file proves no reading: the receipt is `dispatch-attempted` through tier F, and
//! only the agent's own acknowledgment says more. A message that may be read a limited number
//! of times is not written, because a file can be read any number of times.
use super::{Agent, TICK, briefing, domain};
use crate::ops::DispatchContext;
use crate::{Error, Result};
use rtk_adapters::AdapterError;
use rtk_adapters::file_drop::{FileDrop, Shown};
use rtk_env::log::{Step, note};
use rtk_sdk::{InboxState, Unread};
use rtk_types::{HasOutcome, Outcome, WakeTier};
use rtk_wake::NotificationFlags;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// The most messages the directory holds; more wait in the inbox.
const MAX_FILES: usize = 256;
/// The unread messages one pass looks at. More than the directory holds, because some cannot be
/// written and must not keep out the ones after them.
const MAX_CONSIDERED: usize = 16 * MAX_FILES;

/// `activates` says that wakes start the agent's command, which then takes them first.
pub(super) async fn run(
    context: Arc<DispatchContext>,
    agent: Agent,
    activates: bool,
    stop: CancellationToken,
) {
    let Some(directory) = agent.config.file_drop.clone() else {
        return;
    };
    let endpoint = agent.runtime.endpoint();
    let mut changes = endpoint.changes();
    let principal = agent.runtime.principal();
    loop {
        let unread = endpoint.unacknowledged(MAX_CONSIDERED).await;
        let known = unread.as_ref().ok().cloned();
        let passed = match unread {
            Ok(unread) => pass(&agent, &directory, activates, unread).await,
            Err(error) => Err(domain(error)),
        };
        // After a failure only time helps.
        let known = known.filter(|_| passed.is_ok());
        let (written, outcome) = match passed {
            Ok(written) => (written, None),
            Err(error) => {
                note!(
                    Warn,
                    Step::Agent,
                    "file drop is behind its inbox; tried again later",
                    principal,
                    outcome = error.outcome()
                );
                (Written::default(), Some(error.outcome()))
            }
        };
        let count = |count| u32::try_from(count).unwrap_or(u32::MAX);
        let view = rtk_api::dto::FileDropView {
            directory: directory.display().to_string(),
            messages: count(written.messages),
            withheld: count(written.withheld),
            outcome,
            protection: protection(
                &directory,
                activates && agent.host.is_here() && !agent.config.confined,
            ),
        };
        context
            .lifecycle
            .adapters
            .update(principal, |adapter| adapter.file_drop = Some(view));
        // The endpoint signals every change, and most have nothing to do with the inbox. A pass
        // reads the whole directory, so only other unread messages start one before its time.
        let tick = tokio::time::sleep(TICK);
        tokio::pin!(tick);
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                () = &mut tick => break,
                Ok(()) = changes.changed() => {
                    if let Some(known) = &known
                        && endpoint
                            .unacknowledged(MAX_CONSIDERED)
                            .await
                            .is_ok_and(|unread| unread != *known)
                    {
                        break;
                    }
                }
            }
        }
    }
}

/// What a pass left in the directory.
#[derive(Default)]
struct Written {
    messages: usize,
    /// Unread messages that are not there: held, burned, or readable only so often.
    withheld: usize,
}

/// Bring the directory in step with `unread`. It ends early only for the directory or the store;
/// what concerns one message leaves out that message alone.
async fn pass(
    agent: &Agent,
    directory: &Path,
    activates: bool,
    unread: Vec<Unread>,
) -> Result<Written> {
    let endpoint = agent.runtime.endpoint();
    let path = directory.to_owned();
    let principal = agent.runtime.principal();
    let drop = blocking(move || Ok(FileDrop::open(&path)?.for_agent(principal))).await?;
    let wanted: BTreeSet<_> = unread.iter().map(|unread| unread.entry.message).collect();
    let (mut drop, held) = blocking(move || {
        let mut held = BTreeSet::new();
        for path in drop.records()? {
            // Whatever is not this agent's own record stays as it is.
            let Some(record) = drop.own_record(&path)? else {
                continue;
            };
            if wanted.contains(&record.message) {
                held.insert(record.message);
            } else {
                drop.remove(&record.message)?;
            }
        }
        Ok((drop, held))
    })
    .await?;
    let mut written = Written {
        messages: held.len(),
        withheld: 0,
    };
    for unread in unread {
        let entry = unread.entry;
        // An activated agent's wakes are taken by its next run; its file follows.
        if held.contains(&entry.message) || (activates && entry.state == InboxState::Pending) {
            continue;
        }
        if written.messages >= MAX_FILES {
            break;
        }
        // What a gate holds is not asked for again: it says so once.
        let open = matches!(
            entry.state,
            InboxState::Pending | InboxState::InboxOnly | InboxState::Dispatched(_)
        );
        if unread.limited_views || !open {
            written.withheld += 1;
            continue;
        }
        let shown = async {
            let dispatched = endpoint.dispatch(entry.message).await.map_err(domain)?;
            Ok::<_, Error>(
                briefing::content(&agent.runtime, entry.message)
                    .await?
                    .map(|content| (dispatched, content)),
            )
        };
        let (dispatched, content) = match shown.await {
            Ok(Some(shown)) => shown,
            Ok(None) => {
                written.withheld += 1;
                continue;
            }
            Err(error) => {
                note!(
                    Debug,
                    Step::Agent,
                    "a message is not in the file drop",
                    principal = agent.runtime.principal(),
                    message = entry.message,
                    outcome = error.outcome()
                );
                written.withheld += 1;
                continue;
            }
        };
        let flags = NotificationFlags {
            mentioned: entry.mentioned,
            replied_to: entry.replied_to,
        };
        let shown = Shown {
            text: content.text,
            on_behalf_of: content.on_behalf_of,
            shared: content.shared,
            origin: content.origin,
            host_readable: content.host_readable,
            trust: Some(content.trust),
        };
        let (kept, wrote) = blocking(move || {
            let wrote =
                match drop.write_as(&dispatched.message_value, dispatched.sender, shown, flags) {
                    Ok(_) => true,
                    // Another file has the name of this one. It is not this writer's to replace.
                    Err(AdapterError::InvalidInput(_)) => false,
                    Err(error) => return Err(error),
                };
            Ok((drop, wrote))
        })
        .await?;
        drop = kept;
        if !wrote {
            written.withheld += 1;
            continue;
        }
        endpoint
            .dispatch_attempted(entry.message, WakeTier::F)
            .await
            .map_err(domain)?;
        written.messages += 1;
    }
    Ok(written)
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
/// `own_account` says that the agent is started as the daemon's own user.
fn protection(directory: &Path, own_account: bool) -> String {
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
