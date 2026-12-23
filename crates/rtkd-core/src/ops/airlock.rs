//! The airlock (PRD §12.9) through the local API, and the daemon's side of the introductions that
//! fill it. A held invitation is accepted through `confirm` with a ceremony over its proposal.
use super::*;
use rtk_api::dto::{AirlockItemView, AirlockView, Empty, SentIntroductionView};
use rtk_sdk::{IntroductionStatus, SentIntroduction};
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
                            confidentiality: item.confidentiality,
                            name: item.name,
                            label: item.label,
                            history: super::space::history_choice(&item.history),
                            without_separation: item.without_separation,
                            note: item.note,
                            until: item.until,
                            proposal: item.proposal,
                        })
                        .collect(),
                    sent: sent.into_iter().map(sent_view).collect(),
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

pub(super) fn sent_view(sent: SentIntroduction) -> SentIntroductionView {
    SentIntroductionView {
        space: sent.space,
        recipient: sent.recipient,
        until: sent.until,
        accepted: sent.status == IntroductionStatus::Accepted,
        outcome: match sent.status {
            IntroductionStatus::Ended(outcome) => Some(outcome),
            _ => None,
        },
    }
}

/// Beats an endpoint whose state stands still waits between two looks at the broker.
const IDLE_BEATS: u32 = 10;

impl DispatchContext {
    /// Where what `endpoint` just sent `peer` about `space` stands. Where both are served by this
    /// daemon, what the peer's consent decides is known at once and waited for: unless it asks
    /// its controller, or takes longer than a caller should be kept.
    pub(super) async fn decided(
        &self,
        endpoint: &EndpointRuntime,
        peer: rtk_types::PrincipalId,
        space: rtk_types::SpaceId,
    ) -> Result<SentIntroduction> {
        let look = async || {
            let sent = endpoint.endpoint().sent_introductions().await;
            sent.map_err(domain)?
                .into_iter()
                .find(|sent| sent.space == space && sent.recipient == peer)
                .ok_or_else(|| Error::refused(Outcome::NotFound, "invitation"))
        };
        self.lifecycle.introductions.notify_one();
        let Some(local) = self.agents.local(peer).await else {
            return look().await;
        };
        let decided = async {
            loop {
                let sent = look().await?;
                let held = local.endpoint().airlock().await.map_err(domain)?;
                if sent.status != IntroductionStatus::Pending
                    || held.iter().any(|item| item.space == space)
                {
                    return Ok(sent);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                self.lifecycle.introductions.notify_one();
            }
        };
        match tokio::time::timeout(Duration::from_secs(20), decided).await {
            Ok(sent) => sent,
            Err(_) => look().await,
        }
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
            let kt = runtime.kt_reader().await.ok();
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
