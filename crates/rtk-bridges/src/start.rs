//! Starting a conversation from a platform (PRD §17.6 "Start talking", §6.11, §13.9).
//!
//! A platform user messages the bridge's own account with `talk <handle>`, a typed command like any
//! other, authenticated by the platform's signature on the event that carries it. The bridge does
//! not run it as that user's operation: it is a request to the bridge itself, which says what it
//! would create before it creates anything, and then asks the counterpart through the same dialogue
//! every member of the space reads. A user whose linked principal has an enrolled device is first
//! offered a direct space, and keeps to the platform by saying `talk <handle> here`. A pairing code
//! needs the key exchange this build does not have, so it is refused with its exact outcome.
use crate::bridge::{Bridge, transient};
use crate::dialogue::Progress;
use crate::error::mapped;
use crate::identity::{Account, StartOffer};
use crate::outbound::PlatformTransport;
use crate::registration::Registration;
use crate::store::{get, key, put};
use crate::{Error, Result};
use rtk_env::log::{Step, note};
use rtk_types::{Outcome, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};

/// The command a platform user sends the bridge to start a conversation.
pub const START: &str = "talk";
/// What a user who got the command wrong is told.
pub const USAGE: &str = "Say `talk name@org` to start a conversation with someone, or `talk name@org here` to keep it on this platform.";
/// What a user who offered a pairing code is told. Pairing needs a key exchange this build lacks.
pub const PAIRING_UNAVAILABLE: &str =
    "Pairing codes are not available in this build. Use a handle: `talk name@org`.";
/// What a user is told when the person cannot be reached this way, whatever the reason.
pub const UNREACHABLE: &str = "That person cannot be reached from here.";

/// What a user is told instead while the bridge does not know yet what the log says of everybody in
/// the space, as after it was away or when the log has just grown. Both are the same whoever was asked
/// for, whether they exist, and whether they said no.
pub const NOT_KNOWN_YET: &str =
    "The bridge does not know yet who can be reached from here. Try again in a few minutes.";

/// What a user is told beside the opening words while the other person is not in the conversation:
/// nobody reads there what was said before they came in.
pub const NOT_IN_YET: &str =
    "They have to join first. What you write before that does not reach them.";

/// What such a user is told once the other person, by the `{handle}` the user gave, is in.
pub const HAS_JOINED: &str = "{handle} has joined. What you write now reaches them.";

/// What a user is told who asked for people too often, whoever they ask for now.
pub const ASKED_TOO_OFTEN: &str = "You have asked for people too often. Try again tomorrow. Conversations you already have go on.";

/// How often one platform user may ask for somebody within [`ASKING`]: each request can look up a name
/// and put a question before a person (PRD §13.3).
#[derive(Serialize, Deserialize)]
pub(crate) struct Requests(Vec<(bool, rtk_types::Timestamp)>);
#[derive(Serialize)]
pub(crate) enum Admission {
    Existing,
    New,
    Full,
}
impl Requests {
    pub(crate) fn decide(&self, now: rtk_types::Timestamp) -> Admission {
        let mut count = 0;
        for (same, at) in &self.0 {
            if at.saturating_add(ASKING) > now {
                if *same {
                    return Admission::Existing;
                }
                count += 1;
            }
        }
        if count >= MAX_ASKED {
            Admission::Full
        } else {
            Admission::New
        }
    }
}

const MAX_ASKED: usize = 20;
const ASKING: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);

#[cfg(feature = "email")]
const DAY: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);

/// Requests kept at once for one attachment; more wait on the platform's own retry.
const PENDING: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Start {
    event: String,
    account: Account,
    text: String,
    #[serde(default)]
    ask: Ask,
}
/// What a platform user asks of the bridge itself.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Ask {
    /// To talk to somebody.
    #[default]
    Talk,
    /// To be told what is new in these conversations (PRD §17.6 "See updates").
    Updates(Vec<rtk_types::RegistrationId>),
    /// Something by a mail that only claims to be from them.
    #[cfg(feature = "email")]
    Unproven,
}
/// Whether the command `name` asks something of the bridge itself, and is no operation of the space.
pub(crate) fn asks_the_bridge(name: &str) -> bool {
    [START, crate::updates::UPDATES].contains(&name)
}

/// What a pass over the start requests of one attachment did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartReport {
    /// Requests answered to a conclusion: the user was told, and a conversation was created where
    /// the user asked for one.
    pub handled: usize,
    /// Requests refused for good, each with the typed reason; the user was told.
    pub refused: Vec<Outcome>,
    /// Why the pass stopped early.
    pub deferred: Option<Outcome>,
}

impl<T> Bridge<T> {
    /// Keep an authenticated start request for the next serving pass. The platform's own retry of
    /// the same event is kept once.
    pub(crate) async fn record_start(
        &self,
        registration: &Registration,
        event: &str,
        account: Account,
        text: String,
        ask: Ask,
    ) -> Result<()> {
        let config = registration.config();
        if account.platform != config.platform || account.workspace != config.namespace {
            return Err(Outcome::TargetMismatch.into());
        }
        let seen = key("start-seen", &(config.id, event))?;
        let pending = key("start-pending", &config.id)?;
        let start = Start {
            event: event.to_owned(),
            account,
            text,
            ask,
        };
        self.store
            .transaction(move |tx| {
                if get::<bool>(tx, &seen)?.is_some() {
                    return Ok(());
                }
                let mut all: Vec<Start> = get(tx, &pending)?.unwrap_or_default();
                if all.len() >= PENDING {
                    return Err(Outcome::Overloaded.into());
                }
                all.push(start);
                put(tx, &pending, &all)?;
                put(tx, &seen, &true)
            })
            .await
    }
}

impl<T: PlatformTransport> Bridge<T> {
    /// Answer the start requests waiting for this attachment: tell each user what the bridge would
    /// create, and create it unless the user must first choose. A fault in one request never
    /// stops the pass: a definite refusal is told to the user, and only a transient fault ends the
    /// pass before that request.
    pub async fn serve_starts(
        &self,
        registration: &Registration,
        template: &rtk_policy::TemplateDocument,
    ) -> Result<StartReport> {
        let config = registration.config();
        let mut report = StartReport::default();
        self.sync(registration).await?;
        drop(registration.admit(self.clock.now()).await?);
        if !self.ready(config.id).await? {
            return Ok(report);
        }
        let pending = key("start-pending", &config.id)?;
        let all: Vec<Start> = self.store.get(pending.clone()).await?.unwrap_or_default();
        for start in all {
            match self.start_one(registration, &start, template).await {
                Ok(()) => report.handled += 1,
                Err(error) if transient(&error.0) => {
                    report.deferred = Some(error.0);
                    break;
                }
                Err(error) => report.refused.push(error.0),
            }
            let event = start.event;
            let pending = pending.clone();
            self.store
                .transaction(move |tx| {
                    let mut all: Vec<Start> = get(tx, &pending)?.unwrap_or_default();
                    all.retain(|start| start.event != event);
                    put(tx, &pending, &all)
                })
                .await?;
        }
        Ok(report)
    }

    async fn start_one(
        &self,
        registration: &Registration,
        start: &Start,
        template: &rtk_policy::TemplateDocument,
    ) -> Result<()> {
        let config = registration.config();
        let user = &start.account.user;
        let about = crate::dialogue::statement_about(config.space, &("start", &start.event))?;
        let tell = |text: &'static str| {
            self.deliver_direct(registration, about, user, Some(text.to_owned()))
        };
        match &start.ask {
            Ask::Talk => {}
            Ask::Updates(conversations) => {
                let said = self.choose_updates(conversations, &start.text).await?;
                tell(said.unwrap_or_else(|usage| usage)).await?;
                return said.map(drop).map_err(|_| Error(Outcome::Malformed));
            }
            #[cfg(feature = "email")]
            Ask::Unproven => {
                // Once a day at most, so that nobody can have the bridge flood a mailbox by writing
                // in its name.
                let day = self.clock.now().as_millis() / DAY.as_millis();
                let about = crate::dialogue::statement_about(config.space, &("prove", user, day))?;
                self.deliver_direct(registration, about, user, Some(crate::email::PROVE.into()))
                    .await?;
                return Err(Outcome::NotAdmitted.into());
            }
        }
        let mut words = start.text.split_whitespace();
        let target = words.next();
        let keep = match (words.next(), words.next()) {
            (None, _) => Some(false),
            (Some("here"), None) => Some(true),
            _ => None,
        };
        let (Some(target), Some(keep)) = (target, keep) else {
            tell(USAGE).await?;
            return Err(Outcome::Malformed.into());
        };
        if !self.may_ask(start).await? {
            tell(ASKED_TOO_OFTEN).await?;
            return Err(Outcome::PolicyDenied.into());
        }
        if !target.contains('@') {
            tell(PAIRING_UNAVAILABLE).await?;
            return Err(Outcome::CapabilityAbsent.into());
        }
        let (counterpart, unreachable) = self.counterpart(target, config.space).await?;
        let found = match counterpart {
            Some(member) => Some((member, self.progress(&start.account, member).await?)),
            None => None,
        };
        // Nobody is asked again who said no, and whoever asks for them hears what they would hear of a
        // name nobody has, whatever they could be offered.
        let found = found.filter(|(_, progress)| *progress != Progress::Declined);
        let Some((counterpart, progress)) = found else {
            tell(unreachable).await?;
            return Err(Outcome::NotFound.into());
        };
        // Said first, once: what the bridge would create, before it creates anything.
        let (_, offer, said) = self
            .start_plan(config.space, &start.account, counterpart, keep)
            .await?;
        let asks = keep || !matches!(offer, StartOffer::NativeOrBridged { .. });
        let waits = progress == Progress::Waits;
        let said = if asks && waits {
            format!("{said} {NOT_IN_YET}")
        } else {
            said
        };
        // Whoever is told that nobody reads them yet is told when that changes. Kept first: the
        // counterpart may be in before this request is through, and says so only once.
        if asks && waits {
            let awaited =
                crate::dialogue::pair_awaited(config, &start.account.direct_target(), counterpart)?;
            self.store.put(awaited, target.to_owned()).await?;
        }
        self.deliver_direct(registration, about, user, Some(said))
            .await?;
        // A configured failpoint stands for the process stopping here: told, and nothing created.
        rtk_env::failpoint!("bridge.start.said").map_err(|_| Error(Outcome::JournalUnavailable))?;
        if !asks {
            return Ok(());
        }
        self.start_talking(
            registration,
            start.account.clone(),
            counterpart,
            template.clone(),
            keep,
        )
        .await
        .map(drop)
    }

    /// Whether the user of `start` asked for people less than [`MAX_ASKED`] times lately. The same
    /// request counts once, however often it is tried.
    async fn may_ask(&self, start: &Start) -> Result<bool> {
        let now = self.clock.now();
        let account = &start.account;
        let asked = key(
            "start-asked",
            &(account.platform, &account.workspace, &account.user),
        )?;
        let event = start.event.clone();
        let store = self.store.clone();
        self.store
            .transaction(move |tx| {
                let mut all: Vec<(String, rtk_types::Timestamp)> =
                    get(tx, &asked)?.unwrap_or_default();
                let requests = Requests(all.iter().map(|(id, at)| (*id == event, *at)).collect());
                let decision = requests.decide(now);
                crate::trace::record(&store, crate::trace::START, &requests, &decision, now);
                match decision {
                    Admission::Existing => return Ok(true),
                    Admission::Full => {
                        rtk_env::log::note!(
                            Refused,
                            rtk_env::log::Step::Bridge,
                            "platform start limit reached",
                            limit = MAX_ASKED
                        );
                        return Ok(false);
                    }
                    Admission::New => {}
                }
                all.retain(|(_, at)| at.saturating_add(ASKING) > now);
                all.push((event, now));
                put(tx, &asked, &all)?;
                Ok(true)
            })
            .await
    }

    /// The member of `space` a start request names, by what the log says of the members' handles, and
    /// what to tell the user if nobody is reached. Nothing is asked of the log here: it would learn who
    /// is asked for, and a stranger could make the bridge work. A pairing code is not a handle and this
    /// build has no key exchange to check one with.
    async fn counterpart(
        &self,
        target: &str,
        space: SpaceId,
    ) -> Result<(Option<PrincipalId>, &'static str)> {
        let named = self.endpoint.members_named(space, target.to_owned()).await;
        let named = match named.map_err(mapped) {
            Ok(named) => named,
            Err(error) if transient(&error.0) => return Err(error),
            Err(_) => return Ok((None, UNREACHABLE)),
        };
        // Whether a handle exists is not told (§13.9), nor why nobody is reached by it.
        let unreachable = match named.complete {
            true => UNREACHABLE,
            false => NOT_KNOWN_YET,
        };
        let counterpart = match named.holders.as_slice() {
            [] => None,
            [one] => Some(*one),
            several => {
                note!(
                    Refused,
                    Step::Bridge,
                    "somebody on the platform asked for a name that the log gives to more than one member of the space, so nobody was asked; the organization's identity authority has to give the name to one of them",
                    space,
                    holders = several.len()
                );
                None
            }
        };
        Ok((counterpart, unreachable))
    }
}
