//! The airlock (PRD §12.9) through the local API, and the daemon's side of the introductions that
//! fill it. A held invitation is accepted through `confirm` with a ceremony over its proposal.
use super::*;
use rtk_api::dto::{AirlockItemView, AirlockView, Empty, SentIntroductionView};
use rtk_sdk::IntroductionStatus;
use std::time::Duration;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let sdk = endpoint.endpoint();
    match request {
        Request::AirlockList(_) => {
            let held = sdk.airlock().await.map_err(domain)?;
            let sent = sdk.sent_introductions().await.map_err(domain)?;
            crate::api::completed(
                operation,
                AirlockView {
                    held: held
                        .into_iter()
                        .map(|item| AirlockItemView {
                            space: item.space,
                            sender: item.inviter,
                            org: item.org,
                            introduction: item.introduction,
                            direct: item.direct,
                            note: item.note,
                            until: item.until,
                            proposal: item.proposal,
                        })
                        .collect(),
                    sent: sent
                        .into_iter()
                        .map(|item| SentIntroductionView {
                            space: item.space,
                            recipient: item.recipient,
                            until: item.until,
                            accepted: item.status == IntroductionStatus::Accepted,
                            outcome: match item.status {
                                IntroductionStatus::Ended(outcome) => Some(outcome),
                                _ => None,
                            },
                        })
                        .collect(),
                },
            )
        }
        Request::AirlockDecline(input) => {
            sdk.decline_from_airlock(input.space)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, Empty {})
        }
        _ => Err(Error::malformed("airlock operation mismatch")),
    }
}

/// Beats an endpoint whose state stands still waits between two looks at the broker.
const IDLE_BEATS: u32 = 10;

impl DispatchContext {
    /// The direct space an introduction opened, for a caller that waits a moment: `None` when it
    /// waits for a controller, was declined, or took longer than a caller should be kept. When
    /// this daemon serves both sides, what the peer's consent decides is known at once; another
    /// machine takes a few seconds, and nothing tells its silence from a person who thinks.
    pub(super) async fn introduced(
        &self,
        endpoint: &EndpointRuntime,
        peer: rtk_types::PrincipalId,
        space: rtk_types::SpaceId,
    ) -> Option<rtk_sdk::SpaceInfo> {
        let peer = self.agents.local(peer).await;
        let (look, limit) = match &peer {
            Some(_) => (Duration::from_millis(100), Duration::from_secs(20)),
            None => (Duration::from_secs(1), Duration::from_secs(10)),
        };
        let decided = async {
            loop {
                self.lifecycle.introductions.notify_one();
                tokio::time::sleep(look).await;
                let sent = endpoint.endpoint().sent_introductions().await.ok()?;
                match sent.into_iter().find(|sent| sent.space == space)?.status {
                    IntroductionStatus::Accepted => {
                        return endpoint.endpoint().space_info(space).await.ok();
                    }
                    IntroductionStatus::Ended(_) => return None,
                    IntroductionStatus::Pending => {}
                }
                if let Some(peer) = &peer {
                    let held = peer.endpoint().airlock().await.ok()?;
                    if held.iter().any(|item| item.space == space) {
                        return None;
                    }
                }
            }
        };
        tokio::time::timeout(limit, decided).await.ok()?
    }

    /// Wait for the conversation `peer` started and this principal accepted to open here.
    pub(super) async fn opened(
        &self,
        endpoint: &EndpointRuntime,
        peer: rtk_types::PrincipalId,
    ) -> Result<()> {
        let opened = async {
            while endpoint
                .endpoint()
                .direct_space(peer)
                .await
                .map_err(domain)?
                .is_none()
            {
                self.lifecycle.introductions.notify_one();
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Ok(())
        };
        tokio::time::timeout(Duration::from_secs(20), opened)
            .await
            .map_err(|_| {
                Error::refused(
                    Outcome::TimedOut,
                    "the conversation they started is still opening: ask again, or start another with --new",
                )
            })?
    }

    /// Send, receive and answer introductions for the owner and managed agents.
    pub async fn run_introductions(self: Arc<Self>) {
        let stop = &self.lifecycle.shutdown;
        let mut beat = tokio::time::interval(Duration::from_secs(2));
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let pass = async |runtime: &EndpointRuntime| {
            let Ok(client) = runtime.sequencer().await else {
                return;
            };
            let kt = runtime.kt_source().await;
            if let Err(error) = runtime
                .endpoint()
                .drive_introductions(&client, kt.as_ref())
                .await
            {
                tracing::debug!(outcome = %error.outcome(), "an introduction waits for the next pass");
            }
        };
        // The broker is asked at every beat only while this endpoint's own state moves, as it
        // does when a controller decides; what another principal did is looked for less often.
        let mut asked = std::collections::HashMap::new();
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                () = self.lifecycle.introductions.notified() => asked.clear(),
                _ = beat.tick() => {}
            }
            let agents = self.agents.endpoints().await;
            for runtime in self.endpoint.iter().chain(&agents) {
                let (changes, idle) = asked
                    .entry(runtime.device())
                    .or_insert_with(|| (runtime.endpoint().changes(), IDLE_BEATS));
                *idle += 1;
                if !changes.has_changed().unwrap_or(true) && *idle < IDLE_BEATS {
                    continue;
                }
                changes.mark_unchanged();
                *idle = 0;
                // A stop ends a pass midway: every step it interrupts is committed or not.
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = pass(runtime) => {}
                }
            }
        }
    }
}
