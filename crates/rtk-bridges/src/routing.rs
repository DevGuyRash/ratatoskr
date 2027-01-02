//! Route a platform reply before sealing it (§6.11, §17.6). A connection and a
//! callback both serve the whole account. Neither one's reader selects a space.
use crate::bridge::Bridge;
use crate::error::mapped;
use crate::ingest::{InboundMessage, VerifiedEvent};
use crate::registration::Registration;
use crate::store::{get, key, put};
use crate::{Error, Result};
use rtk_types::{Outcome, RegistrationId};
use serde::{Deserialize, Serialize};

pub(crate) const CHOOSE: &str = "Start your message with “to name@org” to choose a conversation.";

/// The registration for a prompt carries only the fixed sentence. It never
/// receives the event, and a reply to that prompt selects no conversation.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) enum Route {
    Deliver(RegistrationId),
    Prompt(RegistrationId),
}

pub(crate) fn route_key(message: &InboundMessage, event: &VerifiedEvent) -> Result<Vec<u8>> {
    key("event-route", &(&message.account, event.event_id()))
}

pub(crate) fn post_key(id: RegistrationId, post: &str) -> Result<Vec<u8>> {
    key("reply-post", &(id, post))
}

pub(crate) fn selector(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix("to ")?.trim_start();
    let (name, body) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    name.contains('@').then_some((name, body.trim_start()))
}

/// Stop gathering matches at the first ambiguity. A prompt contains no post.
#[derive(Serialize, Deserialize)]
pub(crate) struct Choice {
    fallback: RegistrationId,
    shared: bool,
    matches: Vec<(RegistrationId, bool, bool)>,
}
impl Choice {
    pub(crate) fn decide(&self) -> Route {
        if self.shared {
            return Route::Deliver(self.fallback);
        }
        let mut eligible = self
            .matches
            .iter()
            .filter(|(_, named, parent)| *named && *parent);
        match (eligible.next(), eligible.next()) {
            (Some((id, _, _)), None) => Route::Deliver(*id),
            _ => Route::Prompt(self.fallback),
        }
    }
}

impl<T> Bridge<T> {
    pub(crate) async fn serving_registrations(&self) -> Result<Vec<Registration>> {
        let mut serving = Vec::new();
        for id in self.attachments().await? {
            let held = self.registration(id).await?;
            if self.ready(id).await?
                && !held.ended(self.clock.now()).await?
                && self.reconcile(&held, false).await?.0
            {
                match held.admit(self.clock.now()).await {
                    Ok(guard) => drop(guard),
                    Err(Error(Outcome::PolicyDenied)) => continue,
                    Err(error) => return Err(error),
                }
                serving.push(held);
            }
        }
        Ok(serving)
    }

    /// Pin the decision before acknowledging a callback or starting an effect.
    /// Even a refusal must survive a restart and a change in the live pairs.
    pub(crate) async fn route(
        &self,
        event: &VerifiedEvent,
        message: &InboundMessage,
        serving: Option<Vec<Registration>>,
    ) -> Result<Route> {
        if self
            .store
            .is_own_post(event.platform(), &message.account.workspace, event.post())
            .await?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let slot = route_key(message, event)?;
        if let Some(route) = self.store.get(slot.clone()).await? {
            return Ok(route);
        }
        let serving = match serving {
            Some(held) => held,
            None => self.serving_registrations().await?,
        };
        let mut candidates = Vec::new();
        for held in serving {
            if message.addressed_to(held.config())
                && (!held.is_pair().await?
                    || message.account.direct_target() == held.config().target)
            {
                candidates.push(held);
            }
        }
        let route = self.choose(event, message, &candidates).await?;
        self.store
            .transaction(move |tx| {
                if let Some(previous) = get(tx, &slot)? {
                    return Ok(previous);
                }
                put(tx, &slot, &route)?;
                Ok(route)
            })
            .await
    }

    /// Whether the user of `pair` asked for its other person as `name`.
    pub(crate) async fn is_named(&self, pair: &Registration, name: &str) -> Result<bool> {
        let config = pair.config();
        let info = self
            .endpoint
            .space_info(config.space)
            .await
            .map_err(mapped)?;
        let rtk_sdk::SpaceKind::BridgedPair { counterpart, .. } = info.kind else {
            return Ok(false);
        };
        let asked = crate::dialogue::pair_awaited(config, &config.target, counterpart)?;
        Ok(self.store.get::<String>(asked).await?.as_deref() == Some(name))
    }

    async fn choose(
        &self,
        event: &VerifiedEvent,
        message: &InboundMessage,
        candidates: &[Registration],
    ) -> Result<Route> {
        let first = candidates.first().ok_or(Error(Outcome::TargetMismatch))?;
        let fallback = first.config().id;
        // A shared channel belongs to its attachment, including threads begun
        // on the platform before this bridge joined.
        let shared = candidates.len() == 1 && !first.is_pair().await?;
        let mut choice = Choice {
            fallback,
            shared,
            matches: Vec::new(),
        };
        if !shared {
            let name = selector(&message.text).map(|(name, _)| name);
            let parents = event.reply_posts()?;
            let mut count = 0;
            for held in candidates {
                let id = held.config().id;
                let named = match name {
                    Some(name) => self.is_named(held, name).await?,
                    None => true,
                };
                let mut matches = named;
                if named {
                    for post in &parents {
                        if !self
                            .store
                            .get::<bool>(post_key(id, post)?)
                            .await?
                            .unwrap_or(false)
                        {
                            matches = false;
                            break;
                        }
                    }
                }
                choice.matches.push((id, named, matches));
                if matches {
                    count += 1;
                    if count == 2 {
                        break;
                    }
                }
            }
        }
        let route = choice.decide();
        crate::trace::record(
            &self.store,
            crate::trace::CHOICE,
            &choice,
            &route,
            self.clock.now(),
        );
        Ok(route)
    }
}
