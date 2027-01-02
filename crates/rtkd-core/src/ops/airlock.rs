//! The airlock (PRD §12.9) through the local API, and the daemon's side of the introductions that
//! fill it. A held invitation is accepted through `confirm` with a ceremony over its proposal.
use super::*;
use rtk_api::dto::{AirlockItemView, AirlockView, Empty, SentIntroductionView};
use rtk_env::log::{Step, note};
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
                    unsupported: sdk.unsupported_invitations().await.map_err(domain)?,
                    held: held
                        .into_iter()
                        .map(|item| AirlockItemView {
                            space: item.space,
                            sender: item.inviter,
                            org: item.who.credential.map(|(_, org)| org),
                            who: item.who.to_string(),
                            introduction: item.introduction,
                            direct: item.direct,
                            name: item.name,
                            label: item.label,
                            archive_warning: rtk_sdk::archive_warning(&item.history)
                                .map(str::to_owned),
                            history: super::space::history_choice(&item.history),
                            without_separation: item.without_separation,
                            confidentiality: item.confidentiality,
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
        notice: notice(&sent),
        outcome: match sent.status {
            IntroductionStatus::Ended(outcome) => Some(outcome),
            _ => None,
        },
        ended_by: sent.ended_by,
    }
}

pub(super) const MISMATCH: &str = "The identity or signature on the introduction does not fit the verified records. Check the person's ID and home organization before trying again.";

fn notice(sent: &SentIntroduction) -> Option<String> {
    if sent.status == IntroductionStatus::Ended(Outcome::SignatureInvalid) {
        return Some(MISMATCH.into());
    }
    if sent.direct && (!sent.unheard.is_empty() || !sent.refused.is_empty()) {
        return Some(format!(
            "A device refused or has not confirmed joining this direct conversation. Ask the other person. If they cannot use it, start a new conversation with `rtk dm {} --new`.",
            sent.recipient
        ));
    }
    let remove = |device: &rtk_types::DeviceId| {
        let since = sent.admissions.get(device)?;
        Some(format!(
            "`rtk space remove {} {} --device {device} --since {}`",
            sent.space, sent.recipient, since.0
        ))
    };
    let unheard = sent.unheard.iter().map(|device| {
        format!(
            "It is not known whether device {device} of the recipient joined. It was added to the space and is a member there, and nothing was heard from it since: it may be reading along, or it may never have come. Ask the recipient. If the device is not in the space for them, {} takes out this one device and nobody else, and then you can invite them again.",
            remove(device).unwrap_or_else(|| "a removal using the current position from space get".into())
        )
    });
    let refused = sent.refused.iter().map(|device| {
        format!(
            "Device {device} of the recipient was added to the space and then refused to join. It is still a member there, and this daemon goes on trying to take it out. {} does the same.",
            remove(device).unwrap_or_else(|| "a removal using the current position from space get".into())
        )
    });
    let mut said: Vec<_> = unheard.chain(refused).collect();
    if said.is_empty() {
        return None;
    }
    said.push(
        "If you may not remove members, ask whoever administers the space to do it.".to_owned(),
    );
    Some(said.join(" "))
}

/// Beats an endpoint whose state stands still waits between two looks at the broker.
const IDLE_BEATS: u32 = 10;

impl DispatchContext {
    /// Wait until `peer` can be reached by strangers, where this daemon serves it: an agent that was
    /// added a moment ago has not left its card at the broker yet, and the broker then knows nobody
    /// of that identity.
    pub(super) async fn introducible(&self, peer: rtk_types::PrincipalId) {
        let Some(local) = self.agents.local(peer).await else {
            return;
        };
        let ready = async {
            while !local.endpoint().takes_introductions().await.unwrap_or(true) {
                self.lifecycle.introductions.notify_one();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(20), ready).await;
    }

    /// Where what `endpoint` just sent `peer` about `space` stands. Where both are served by this
    /// daemon, what the peer's consent decides is known at once and waited for: unless it asks
    /// its controller, or takes longer than a caller should be kept. Another machine takes a few
    /// seconds, and nothing tells its silence from a person who thinks: it is given `elsewhere`.
    pub(super) async fn decided(
        &self,
        endpoint: &EndpointRuntime,
        peer: rtk_types::PrincipalId,
        space: rtk_types::SpaceId,
        elsewhere: Duration,
    ) -> Result<SentIntroduction> {
        let look = async || {
            let sent = endpoint.endpoint().sent_introductions().await;
            sent.map_err(domain)?
                .into_iter()
                .find(|sent| sent.space == space && sent.recipient == peer)
                .ok_or_else(|| Error::refused(Outcome::NotFound, "invitation"))
        };
        self.lifecycle.introductions.notify_one();
        // An invitation to oneself is for another computer.
        let local = match peer == endpoint.principal() {
            true => None,
            false => self.agents.local(peer).await,
        };
        let (pause, limit) = match &local {
            Some(_) => (Duration::from_millis(100), Duration::from_secs(20)),
            None => (Duration::from_secs(1), elsewhere),
        };
        let decided = async {
            loop {
                let sent = look().await?;
                let held = match &local {
                    Some(local) => local.endpoint().airlock().await.map_err(domain)?,
                    None => Vec::new(),
                };
                // A device here says within moments whether it joined.
                let joining = local.is_some() && !sent.unheard.is_empty();
                if sent.status != IntroductionStatus::Pending && !joining
                    || held.iter().any(|item| item.space == space)
                {
                    return Ok(sent);
                }
                tokio::time::sleep(pause).await;
                self.lifecycle.introductions.notify_one();
            }
        };
        match tokio::time::timeout(limit, decided).await {
            Ok(sent) => sent,
            Err(_) => look().await,
        }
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
                return None;
            };
            let kt = match runtime.kt_reader().await {
                Ok(kt) => kt,
                Err(error) => return Some((error.outcome(), None)),
            };
            let endpoint = runtime.endpoint();
            let pass = endpoint.drive_introductions(&client, Some(&kt)).await;
            let error = pass.err()?;
            let outcome = error.outcome();
            note!(
                Debug,
                Step::Introductions,
                "an introduction waits for the next pass",
                principal = runtime.principal(),
                outcome
            );
            Some((outcome, error.explanation()))
        };
        // The broker is asked at every beat only while this endpoint's own state moves, as it
        // does when a controller decides; what another principal did is looked for less often.
        let mut asked = std::collections::HashMap::new();
        // Since when an endpoint's passes fail, until its operator was told once.
        let mut failing = std::collections::HashMap::new();
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                () = self.lifecycle.introductions.notified() => asked.clear(),
                _ = beat.tick() => {}
            }
            let agents = self.agents.endpoints().await;
            for runtime in self.endpoint.iter().chain(&agents) {
                let device = runtime.device();
                let (changes, idle) = asked
                    .entry(device)
                    .or_insert_with(|| (runtime.endpoint().changes(), IDLE_BEATS));
                *idle += 1;
                if !changes.has_changed().unwrap_or(true) && *idle < IDLE_BEATS {
                    continue;
                }
                changes.mark_unchanged();
                *idle = 0;
                // A stop ends a pass midway: every step it interrupts is committed or not.
                let failed = tokio::select! {
                    () = stop.cancelled() => return,
                    failed = pass(runtime) => failed,
                };
                let Some((outcome, reason)) = failed else {
                    failing.remove(&device);
                    continue;
                };
                let since = failing
                    .entry(device)
                    .or_insert_with(|| Some(std::time::Instant::now()));
                if since.is_some_and(|since| since.elapsed() > Duration::from_secs(60)) {
                    *since = None;
                    note!(
                        Warn,
                        Step::Introductions,
                        "an invitation or introduction makes no progress",
                        principal = runtime.principal(),
                        since = Duration::from_secs(60),
                        outcome,
                        development_detail = reason.unwrap_or_default()
                    );
                }
            }
        }
    }
}
