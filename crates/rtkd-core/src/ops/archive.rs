//! A space's archive (PRD §7.3, §7.9) through the local API, and the daemon's upkeep of it.
use super::*;
use rtk_api::dto::{ArchiveEpochView, ArchiveReadRequest, ArchiveView};
use std::time::Duration;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match request {
        Request::ArchiveRead(input) => {
            crate::api::completed(operation, read(input, endpoint.endpoint()).await?)
        }
        Request::ArchiveRotate(input) => {
            let epoch = endpoint
                .endpoint()
                .rotate_space_archive(input.space)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, ArchiveEpochView { epoch })
        }
        _ => Err(Error::malformed("archive operation mismatch")),
    }
}

async fn read(input: ArchiveReadRequest, sdk: &rtk_sdk::Endpoint) -> Result<ArchiveView> {
    let archive = sdk.space_archive(input.space).await.map_err(domain)?;
    let limit = input.limit as usize;
    let after = input.after.unwrap_or(rtk_types::Seq(0));
    let mut messages = sdk
        .archived_messages(input.space, after, limit + 1)
        .await
        .map_err(domain)?;
    let more = messages.len() > limit;
    messages.truncate(limit);
    Ok(ArchiveView {
        custodians: archive.custodians,
        retention: archive.retention,
        custodian: archive.custodian,
        epoch: archive.epoch,
        complete: archive.complete,
        owed: archive.owed,
        omitted: archive.omitted,
        unanswered: archive.unanswered,
        next: more
            .then(|| messages.last().map(|message| message.message.seq))
            .flatten(),
        messages: messages
            .into_iter()
            .map(|held| {
                sdk.archived_view(rtk_sdk::HistoricalMessage {
                    message: held.message,
                    author: held.sender,
                    on_behalf_of: held.on_behalf_of,
                    thread: held.thread,
                    kind: held.kind,
                    at: held.at,
                    host_readable: Some(held.host_readable),
                    body: held.body,
                })
                .map_err(domain)
            })
            .collect::<Result<_>>()?,
    })
}

impl DispatchContext {
    /// Keep the archives of the owner's and the managed agents' spaces: archive what was
    /// sequenced, answer and ask for what came before a join, erase and rotate.
    pub async fn run_archives(self: Arc<Self>) {
        let stop = &self.lifecycle.shutdown;
        let mut beat = tokio::time::interval(Duration::from_secs(2));
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                _ = beat.tick() => {}
            }
            let agents = self.agents.endpoints().await;
            for runtime in self.endpoint.iter().chain(&agents) {
                if let Err(error) = runtime.endpoint().maintain_archives().await {
                    tracing::warn!(outcome = %error.outcome(), "archive upkeep deferred");
                }
            }
        }
    }
}
