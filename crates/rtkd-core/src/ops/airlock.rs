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
    /// The direct space an introduction between two agents of this installation opened. Both are
    /// served here, so what the peer's consent decides is known at once: `None` when it waits
    /// for a controller, was declined, or took longer than a caller should be kept.
    pub(super) async fn introduced(
        &self,
        endpoint: &EndpointRuntime,
        peer: rtk_types::PrincipalId,
        space: rtk_types::SpaceId,
    ) -> Option<rtk_sdk::SpaceInfo> {
        let peer = self.agents.local(peer).await?;
        let decided = async {
            loop {
                self.lifecycle.introductions.notify_one();
                tokio::time::sleep(Duration::from_millis(100)).await;
                let sent = endpoint.endpoint().sent_introductions().await.ok()?;
                match sent.into_iter().find(|sent| sent.space == space)?.status {
                    IntroductionStatus::Accepted => {
                        return endpoint.endpoint().space_info(space).await.ok();
                    }
                    IntroductionStatus::Ended(_) => return None,
                    IntroductionStatus::Pending => {}
                }
                let held = peer.endpoint().airlock().await.ok()?;
                if held.iter().any(|item| item.space == space) {
                    return None;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), decided)
            .await
            .ok()?
    }

    /// Whether the broker knows nobody to hold the introduction for: its answer comes at once, and
    /// without it the introduction would look like one that waits for a person (§12.9, §18.1).
    pub(super) async fn unreachable(
        &self,
        endpoint: &EndpointRuntime,
        space: rtk_types::SpaceId,
    ) -> bool {
        let answered = async {
            loop {
                self.lifecycle.introductions.notify_one();
                let sent = endpoint.endpoint().sent_introductions().await.ok()?;
                let sent = sent.into_iter().find(|sent| sent.space == space)?;
                match sent.status {
                    IntroductionStatus::Ended(outcome) => {
                        return Some(outcome == rtk_types::Outcome::NotFound);
                    }
                    IntroductionStatus::Pending if !sent.delivered => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    _ => return Some(false),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), answered)
            .await
            .ok()
            .flatten()
            .unwrap_or(false)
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
