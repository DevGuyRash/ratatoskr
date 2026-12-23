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

impl DispatchContext {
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
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                _ = beat.tick() => {}
            }
            let agents = self.agents.endpoints().await;
            for runtime in self.endpoint.iter().chain(&agents) {
                // A stop ends a pass midway: every step it interrupts is committed or not.
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = pass(runtime) => {}
                }
            }
        }
    }
}
