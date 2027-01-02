//! This device's registration for content-free push pings (PRD §5): a sleeping phone is told
//! "you have something on broker X" through APNs or FCM and fetches everything itself. The app
//! hands over the token its platform issued; the broker keeps it only while it runs, so every
//! session presents it again.
use crate::client::{BrokerClient, Session};
use crate::store::{Tx, kind};
use crate::{Endpoint, Result};
use rtk_broker::wire::PushRegister;
use rtk_proto::{BrokerId, Frame, FrameTransport};
use rtk_types::Outcome;
pub use rtk_wake::PingDecision;
use serde::{Deserialize, Serialize};

pub use rtk_broker::wire::PushPlatform;

const KEY: &[u8] = b"push-registration";
/// The broker's bound on a token.
const MAX_TOKEN: usize = 4_096;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    platform: PushPlatform,
    /// Empty once the app withdrew its registration and the broker has yet to hear of it.
    #[serde(with = "serde_bytes")]
    token: Vec<u8>,
    /// The broker's last answer to exactly this registration: `None` until it gives one.
    answer: Option<std::result::Result<(), Outcome>>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    replacements: std::collections::BTreeMap<BrokerId, std::result::Result<(), Outcome>>,
}

impl Record {
    fn status(&self, broker: Option<BrokerId>) -> PushStatus {
        if self.token.is_empty() {
            return PushStatus::Absent;
        }
        let answer = match broker {
            None => self.answer.as_ref(),
            Some(broker) => self.replacements.get(&broker),
        };
        match answer {
            None => PushStatus::Pending(self.platform),
            Some(Ok(())) => PushStatus::Registered(self.platform),
            Some(Err(outcome)) => PushStatus::Refused(self.platform, outcome.clone()),
        }
    }
}

/// What became of the device's push registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushStatus {
    /// No push token is registered.
    Absent,
    /// The broker has not been told yet.
    Pending(PushPlatform),
    /// The broker pings this device through this platform.
    Registered(PushPlatform),
    /// The broker refused, `capability-absent` when it has no credentials for the platform.
    Refused(PushPlatform, Outcome),
}

fn load(tx: &Tx<'_>) -> Result<Option<Record>> {
    tx.get(kind::SINGLETON, KEY)
}

impl Endpoint {
    /// Charge a content-free push before opening a connection on a sleeping device.
    /// An already connected client uses [`BrokerClient::receive_push_ping`] instead.
    pub async fn admit_push_ping(&self) -> Result<PingDecision> {
        self.run(|ctx| {
            const PINGS: &[u8] = b"push-ping-history";
            let mut history = ctx
                .tx
                .get::<rtk_wake::PingHistory>(kind::SINGLETON, PINGS)?
                .unwrap_or_default();
            let decision = ctx
                .inner
                .wake
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pings
                .admit_with_history(ctx.now, &mut history);
            if decision == PingDecision::Fetch {
                ctx.tx.put(kind::SINGLETON, PINGS, &history)?;
            }
            Ok(decision)
        })
        .await
    }
}

impl BrokerClient {
    /// Receive a content-free ping for this broker (§11.4). Only an admitted
    /// ping reads the device's cursors. No ping can dispatch a message.
    /// Try the remaining spaces after a failed read, returning the first
    /// failure at the end. Each read gets an equal share of the time left
    /// for the spaces still to visit. The timeout bounds the whole pass.
    pub async fn receive_push_ping(&self, timeout: std::time::Duration) -> Result<PingDecision> {
        let decision = self.endpoint.admit_push_ping().await?;
        if decision == PingDecision::RateLimited {
            return Ok(decision);
        }
        let started = tokio::time::Instant::now();
        tokio::time::timeout(timeout, async {
            // Keep reading a pending departure through its removal commit.
            // Once applied, the retained history no longer grants cursor access.
            let only = self.successor_space;
            let spaces = self
                .endpoint
                .run(move |ctx| {
                    let (route, _) = crate::succession::Route::load(ctx, only)?;
                    let mut spaces = Vec::new();
                    for record in crate::space::all(ctx.tx)? {
                        if record.state != crate::SpaceState::Removed
                            && route.serves(record.space)
                            && !crate::native_broker::is_unpublished(ctx.tx, record.space)?
                        {
                            spaces.push(record.space);
                        }
                    }
                    Ok(spaces)
                })
                .await?;
            let mut first_error = None;
            let total = spaces.len();
            for (index, space) in spaces.into_iter().enumerate() {
                let remaining = timeout.saturating_sub(started.elapsed());
                let share = remaining / u32::try_from(total - index).unwrap_or(u32::MAX);
                if share.is_zero() {
                    return Err(Outcome::TimedOut.into());
                }
                if let Err(error) = self.read_through(space, share).await {
                    first_error.get_or_insert(error);
                }
            }
            first_error.map_or(Ok(decision), Err)
        })
        .await
        .map_err(|_| crate::SdkError::Outcome(Outcome::TimedOut))?
    }
}

impl Endpoint {
    /// Register the token the platform issued to this app, replacing any earlier one. It is
    /// stored here and presented on every broker session, this one included.
    pub async fn register_push(&self, platform: PushPlatform, token: Vec<u8>) -> Result<()> {
        if token.is_empty() || token.len() > MAX_TOKEN {
            return Err(Outcome::Malformed.into());
        }
        self.replace_push(platform, token).await
    }

    /// Withdraw the registration, for an app whose user turned notifications off.
    pub async fn withdraw_push(&self) -> Result<()> {
        let Some(record) = self.run(|ctx| load(ctx.tx)).await? else {
            return Ok(());
        };
        self.replace_push(record.platform, Vec::new()).await
    }

    async fn replace_push(&self, platform: PushPlatform, token: Vec<u8>) -> Result<()> {
        self.run_changed(move |ctx| {
            ctx.tx.put(
                kind::SINGLETON,
                KEY,
                &Record {
                    platform,
                    token,
                    answer: None,
                    replacements: Default::default(),
                },
            )
        })
        .await
    }

    /// Last answer from the broker currently responsible for this space.
    pub async fn push_status_for(&self, space: rtk_types::SpaceId) -> Result<PushStatus> {
        self.run(move |ctx| {
            let broker = crate::succession::session_key(ctx.tx, space)?
                .as_ref()
                .map(BrokerId::from_key);
            Ok(load(ctx.tx)?.map_or(PushStatus::Absent, |record| record.status(broker)))
        })
        .await
    }

    /// A home acknowledgment alone does not cover a newly installed broker.
    pub async fn push_status(&self) -> Result<PushStatus> {
        self.run(|ctx| {
            let Some(record) = load(ctx.tx)? else {
                return Ok(PushStatus::Absent);
            };
            let mut status = record.status(None);
            for space in crate::space::all(ctx.tx)? {
                if space.is_followed()
                    && let Some(key) = crate::succession::session_key(ctx.tx, space.space)?
                {
                    let here = record.status(Some(BrokerId::from_key(&key)));
                    if matches!(here, PushStatus::Refused(..)) {
                        return Ok(here);
                    }
                    if matches!(status, PushStatus::Registered(_)) {
                        status = here;
                    }
                }
            }
            Ok(status)
        })
        .await
    }
}

/// The registration one session has presented.
#[derive(Default)]
pub(crate) struct Presented {
    registration: Option<PushRegister>,
    replacement: Option<BrokerId>,
    corr: Option<u64>,
}

impl Presented {
    /// Present the stored registration unless this session already did.
    pub(crate) async fn present<T: FrameTransport>(
        &mut self,
        endpoint: &Endpoint,
        session: &mut Session<T>,
        replacement: Option<BrokerId>,
    ) -> Result<()> {
        let registration = endpoint
            .run(|ctx| load(ctx.tx))
            .await?
            .map(|record| PushRegister {
                platform: record.platform,
                token: record.token,
            });
        if registration == self.registration {
            return Ok(());
        }
        self.replacement = replacement;
        self.registration = registration;
        if let Some(registration) = &self.registration {
            let corr = session.corr();
            session.send(vec![Frame::wrap(corr, registration)?]).await?;
            self.corr = Some(corr);
        }
        Ok(())
    }

    /// Whether `corr` answers the presented registration.
    pub(crate) fn answers(&self, corr: u64) -> bool {
        self.corr == Some(corr)
    }

    pub(crate) async fn answered(
        &mut self,
        endpoint: &Endpoint,
        answer: std::result::Result<(), Outcome>,
    ) -> Result<()> {
        self.corr = None;
        let replacement = self.replacement;
        let Some(presented) = self.registration.clone() else {
            return Ok(());
        };
        if let Err(outcome) = &answer {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Delivery,
                "the broker sends this device no push pings",
                outcome
            );
        }
        endpoint
            .run_changed(move |ctx| {
                let Some(mut record) = load(ctx.tx)? else {
                    return Ok(());
                };
                // The app replaced it meanwhile: the answer is about an earlier token.
                if record.platform != presented.platform || record.token != presented.token {
                    return Ok(());
                }
                // Keep withdrawals until every responsible server heard them.
                // A disconnected session may return after the others answered.
                if let Some(broker) = replacement {
                    record.replacements.insert(broker, answer);
                } else {
                    record.answer = Some(answer);
                }
                if record.token.is_empty() && record.answer == Some(Ok(())) {
                    let mut outstanding = false;
                    for space in crate::space::all(ctx.tx)? {
                        if let Some(key) = crate::succession::session_key(ctx.tx, space.space)? {
                            outstanding |=
                                record.replacements.get(&BrokerId::from_key(&key)) != Some(&Ok(()));
                        }
                    }
                    if !outstanding {
                        return ctx.tx.delete(kind::SINGLETON, KEY);
                    }
                }
                ctx.tx.put(kind::SINGLETON, KEY, &record)
            })
            .await
    }
}
