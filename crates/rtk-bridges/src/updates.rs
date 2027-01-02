//! What is new, for somebody who has only the platform (PRD §17.6 "See updates").
//!
//! Such a person has no endpoint that could send them notices, and reads what is said where the bridge
//! mirrors it. With `updates` they choose what the bridge adds there: each new person at once, or a
//! summary by the hour or the day that counts new people, new messages and open requests in fixed
//! words. A summary goes only into the conversation it is about, whose people read the messages
//! anyway.
use crate::bridge::{Bridge, transient};
use crate::dialogue::statement_about;
use crate::error::mapped;
use crate::ingest::{InboundMessage, VerifiedEvent};
use crate::outbound::PlatformTransport;
use crate::registration::{Mode, Registration};
use crate::store::key;
use crate::{Error, Result};
use rtk_env::log::{Step, note};
use rtk_types::{DurationMs, MessageRef, RegistrationId, Seq, Timestamp};
use serde::{Deserialize, Serialize};

/// The command with which a platform user chooses what they are told.
pub const UPDATES: &str = "updates";
/// What a user is told who got the command wrong.
pub const USAGE: &str = "Say `updates every` to hear of each new person at once, `updates hourly` or `updates daily` for a summary, or `updates off` to stop summaries. Messages still come as they are said. For personal mention and reply notices, use `rtk notify add` on your own device.";
/// What a user is told who shares no conversation with this bridge yet.
pub const NO_CONVERSATION: &str =
    "You have no conversation here yet. Say `talk name@org` to start one with someone.";
/// What a user is told of their choice.
pub const EVERY: &str =
    "You will hear here of each new person at once. Messages come as they are said.";
pub const MENTIONS: &str = "Summaries are off for this conversation. All mirrored messages still arrive. For notices about mentions and replies only, use `rtk notify add` on your own device and opt in to both events derived from sealed content.";
pub const HOURLY: &str = "You will get a summary of new people, new messages and open requests here every hour in which there was something new. Messages still come as they are said.";
pub const DAILY: &str = "You will get a summary of new people, new messages and open requests here every day on which there was something new. Messages still come as they are said.";
pub const OFF: &str = "You will get no more summaries.";

/// Log rows read in one pass.
const SCAN: usize = 256;
/// More than this many messages are counted as "more than 20" whatever becomes of some of them.
const MOST: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Choice {
    Every,
    Hourly,
    Daily,
}
impl Choice {
    /// The choice that `word` makes, and what whoever said it is told.
    #[allow(clippy::option_option)]
    fn of(word: &str) -> Option<(Option<Self>, &'static str)> {
        Some(match word.to_ascii_lowercase().as_str() {
            "every" => (Some(Self::Every), EVERY),
            "hourly" => (Some(Self::Hourly), HOURLY),
            "daily" => (Some(Self::Daily), DAILY),
            "mentions" => (None, MENTIONS),
            "off" => (None, OFF),
            _ => return None,
        })
    }
    const fn interval(self) -> DurationMs {
        match self {
            Self::Every => DurationMs::ZERO,
            Self::Hourly => DurationMs::from_hours(1),
            Self::Daily => DurationMs::from_hours(24),
        }
    }
}

/// What one conversation is told, and what is new in it since the last time.
#[derive(Clone, Serialize, Deserialize)]
struct Chosen {
    choice: Choice,
    after: Seq,
    since: Timestamp,
    people: u64,
    messages: Vec<MessageRef>,
    /// Summaries told so far, which gives each its own place in the ledger.
    told: u64,
}
fn chosen_key(id: RegistrationId) -> Result<Vec<u8>> {
    key("updates", &id)
}

/// Whether `words` after the command are a choice, or ask which there are. Anything else is what
/// somebody says to the people of the conversation.
pub(crate) fn is_a_choice(words: &str) -> bool {
    let words = words.trim();
    words.is_empty() || Choice::of(words).is_some()
}

/// How many, as coarsely as a notice says it (PRD §17.6 "Notify: the fixed schema").
fn counted(count: u64, one: &str, several: &str) -> Option<String> {
    Some(match count {
        0 => return None,
        1 => format!("1 {one}"),
        2..=5 => format!("2–5 {several}"),
        6..=20 => format!("6–20 {several}"),
        _ => format!("more than 20 {several}"),
    })
}
fn summary(people: u64, messages: u64, requests: u64) -> Option<String> {
    let parts: Vec<_> = [
        counted(people, "new person", "new people"),
        counted(messages, "new message", "new messages"),
        counted(requests, "open request", "open requests"),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| format!("New here: {}.", parts.join(", ")))
}

impl<T> Bridge<T> {
    /// The conversations that `message` was said in: the one the platform shows it in, or anywhere else
    /// every one its author started. Relay-sealed mail has none, because a summary would be in clear.
    pub(crate) async fn conversations_of(
        &self,
        message: &InboundMessage,
    ) -> Result<Vec<RegistrationId>> {
        let (mut shared, mut own) = (Vec::new(), Vec::new());
        for held in self.serving_registrations().await? {
            let config = held.config();
            if !matches!(config.mode, Mode::Mirror)
                || config.platform != message.account.platform
                || config.namespace != message.account.workspace
            {
                continue;
            }
            if held.is_pair().await? {
                if message.account.direct_target() == config.target {
                    own.push(config.id);
                }
            } else if message.within(config) {
                shared.push(config.id);
            }
        }
        Ok(if shared.is_empty() { own } else { shared })
    }

    /// Keep an authenticated choice for the next serving pass.
    pub(crate) async fn accept_updates(
        &self,
        registration: &Registration,
        event: &VerifiedEvent,
        message: InboundMessage,
    ) -> Result<()> {
        let of = self.conversations_of(&message).await?;
        let text = message.command_text();
        self.record_start(
            registration,
            event.event_id(),
            message.account,
            text,
            crate::start::Ask::Updates(of),
        )
        .await
    }

    /// Take the choice `text` makes for `conversations`, and say what to tell its author.
    pub(crate) async fn choose_updates(
        &self,
        conversations: &[RegistrationId],
        text: &str,
    ) -> Result<std::result::Result<&'static str, &'static str>> {
        let Some((choice, said)) = Choice::of(text.trim()) else {
            return Ok(Err(USAGE));
        };
        if conversations.is_empty() {
            return Ok(Err(NO_CONVERSATION));
        }
        for id in conversations {
            let Some(choice) = choice else {
                self.store.delete(chosen_key(*id)?).await?;
                note!(
                    Debug,
                    Step::Bridge,
                    "stopped conversation summaries by platform request, mirror unchanged",
                    registration = *id
                );
                continue;
            };
            let space = self.registration(*id).await?.config().space;
            let held: Option<Chosen> = self.store.get(chosen_key(*id)?).await?;
            let chosen = match held {
                Some(held) => Chosen { choice, ..held },
                None => Chosen {
                    choice,
                    after: self
                        .endpoint
                        .space_position(space)
                        .await
                        .map_err(mapped)?
                        .cursor,
                    since: self.clock.now(),
                    people: 0,
                    messages: Vec::new(),
                    told: 0,
                },
            };
            self.store.put(chosen_key(*id)?, chosen).await?;
        }
        Ok(Ok(said))
    }
}

impl<T: PlatformTransport> Bridge<T> {
    /// Tell the conversation of `registration` what is new, as somebody there chose.
    pub async fn serve_updates(&self, registration: &Registration) -> Result<()> {
        let config = registration.config();
        let slot = chosen_key(config.id)?;
        let Some(mut held) = self.store.get::<Chosen>(slot.clone()).await? else {
            return Ok(());
        };
        drop(registration.admit(self.clock.now()).await?);
        if !self.ready(config.id).await? {
            return Ok(());
        }
        let summed = held.choice != Choice::Every;
        let me = self.principal().await?;
        let rows = self
            .endpoint
            .deliverable_after(config.space, held.after, SCAN)
            .await
            .map_err(mapped)?;
        let moved = !rows.is_empty();
        for row in rows {
            if row.commit {
                held.people = held.people.saturating_add(row.joined);
            } else if summed && self.bridged(&row, me) && held.messages.len() < MOST {
                held.messages.push(row.message);
            }
            held.after = row.message.seq;
        }
        if moved {
            self.store.put(slot.clone(), held.clone()).await?;
        }
        let now = self.clock.now();
        if now.saturating_since(held.since) < held.choice.interval() {
            return Ok(());
        }
        // What burned meanwhile is not told of.
        let messages = std::mem::take(&mut held.messages);
        let messages = self
            .endpoint
            .eligible_notice_sources(messages, true)
            .await
            .map_err(mapped)?;
        let requests = if summed {
            self.endpoint
                .open_notice_requests(config.space)
                .await
                .map_err(mapped)?
                .len()
        } else {
            0
        };
        // Work that is still open is no news by itself.
        let new = held.people > 0 || !messages.is_empty();
        if let Some(text) = summary(held.people, messages.len() as u64, requests as u64)
            && new
        {
            let about = statement_about(config.space, &("updates", config.id, held.told))?;
            let told = self
                .deliver_direct(registration, about, &config.target, Some(text))
                .await;
            match told {
                Err(Error(outcome)) if transient(&outcome) => return Err(Error(outcome)),
                Err(Error(outcome)) => note!(
                    Refused,
                    Step::Bridge,
                    "a summary the platform did not take",
                    registration = config.id,
                    outcome = outcome
                ),
                Ok(()) => {}
            }
            held.told = held.told.saturating_add(1);
        } else if held.choice == Choice::Every {
            return Ok(());
        }
        held.people = 0;
        held.messages.clear();
        held.since = now;
        self.store.put(slot, held).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_summary_counts_as_coarsely_as_a_notice_and_says_nothing_of_nothing() {
        assert_eq!(summary(0, 0, 0), None);
        assert_eq!(
            summary(1, 3, 0).as_deref(),
            Some("New here: 1 new person, 2–5 new messages.")
        );
        assert_eq!(
            summary(0, 21, 6).as_deref(),
            Some("New here: more than 20 new messages, 6–20 open requests.")
        );
    }
}
