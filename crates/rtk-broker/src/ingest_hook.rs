//! Host-terminated ingest (PRD §17.3 "Ingest webhook" I-2, §25 E4). A provider posts to this broker,
//! which ends TLS, sees the payload, verifies the sender's signature and holds the event until the
//! registrant's own device takes it and seals it into the space. That device has only this broker's
//! word for it, and the message says so. It is a labeled downgrade (path 4): a member with a name
//! and a listener of their own uses I-1, and a host-confidential space refuses this one.
//!
//! An event is stored before it is acknowledged and deleted once it is sealed. A sender's redelivery
//! after that is handed over again, and the member's own record of the event ends it there.
use crate::{
    BrokerError, BrokerResult,
    context::{Caller, Shared, authority},
    keys::WebhookMacs,
    member_hook::{Operation, denied, mapped},
    wire::{self, HostVerified, IngestHook, IngestHookAction, IngestHookStatus},
};
use rtk_proto::{DedupKey, RegistrationKind};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{Generation, HasOutcome, Outcome, RegistrationId, SpaceId, Timestamp, defaults};
use rtk_webhooks::{
    Ed25519VerifyingKey,
    ingest::{
        Acceptance, DurableAccept, IngestConfig, IngestRegistration, Placement, Published, Sender,
        VerifiedIngest, VerifiedProfile,
    },
    registration::Kind,
    signing::TrustedKey,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Events of one registration waiting for its device. Past it the sender is told to come back.
const PENDING: usize = 64;
/// What one answer carries of an event's body.
const PART: usize = 512 * 1024;
/// Keys accepted at once while a rotation retires earlier ones.
const KEYS: usize = 8;
/// Concurrent deliveries of one registration may each lose a race to store theirs.
const RACES: usize = 8;

pub(crate) fn key(id: RegistrationId) -> DedupKey {
    wire::state_key("ingest-hook", id.as_bytes())
}
pub(crate) fn index() -> DedupKey {
    wire::state_key("ingest-hook-index", &[])
}
fn event_key(id: RegistrationId, event: DedupKey) -> DedupKey {
    wire::state_key(
        "ingest-event",
        &[id.as_bytes().as_slice(), &event.0].concat(),
    )
}

#[derive(Serialize, Deserialize)]
struct Hook {
    config: IngestConfig,
    sender: Sender,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    published: Option<Published>,
    expires: Timestamp,
    /// Who registered it: their current rights are read again for every event.
    owner: Caller,
    generation: Generation,
    /// Newest first, each earlier one with when it was replaced.
    keys: Vec<(Key, Option<Timestamp>)>,
    pending: Vec<DedupKey>,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Key {
    Public([u8; 32]),
    /// A secret this broker derives for the sender.
    Shared(Generation),
}

impl Hook {
    fn profile(&self) -> BrokerResult<VerifiedProfile> {
        let source = self.sender.source(self.config.id);
        self.sender
            .declared(source, self.published.as_ref())
            .map_err(mapped)
    }
    fn registration(&self, now: Timestamp) -> BrokerResult<IngestRegistration> {
        let keys = self
            .keys
            .iter()
            .filter(|(_, retired)| {
                retired.is_none_or(|retired| now < retired.saturating_add(defaults::RETRY_HORIZON))
            })
            .map(|(key, _)| match key {
                Key::Public(key) => Ed25519VerifyingKey::from_bytes(key).map(TrustedKey::Ed25519),
                Key::Shared(generation) => {
                    Ok(TrustedKey::CompatHmac(WebhookMacs::handle(*generation)))
                }
            })
            .collect::<rtk_webhooks::Result<Vec<_>>>()
            .map_err(mapped)?;
        IngestRegistration::new(
            self.config.clone(),
            self.profile()?,
            Placement::Host,
            false,
            Ok(()),
            defaults::DEDUP_RETENTION,
            keys,
        )
        .map_err(mapped)
    }
    fn status(&self, secret: Option<String>) -> IngestHookStatus {
        IngestHookStatus {
            expires: self.expires,
            removed: false,
            generation: self.generation,
            keys: self
                .keys
                .iter()
                .filter_map(|(key, _)| match key {
                    Key::Public(key) => Some(*key),
                    Key::Shared(_) => None,
                })
                .collect(),
            secret,
            event: None,
        }
    }
    /// The key of the next generation, and the secret to show for it once.
    fn next_key<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        generation: Generation,
        given: Option<[u8; 32]>,
    ) -> BrokerResult<(Key, Option<String>)> {
        match (self.sender.shares_secret(), given) {
            (true, None) if !self.sender.makes_secret() => Ok((
                Key::Shared(generation),
                Some(
                    shared
                        .keys
                        .webhook_secret(self.config.id, generation)?
                        .to_string(),
                ),
            )),
            (false, Some(key)) => {
                Ed25519VerifyingKey::from_bytes(&key).map_err(mapped)?;
                Ok((Key::Public(key), None))
            }
            _ => Err(BrokerError::refused(Outcome::Malformed)),
        }
    }
    async fn save<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        prior: Option<Vec<u8>>,
        declare: bool,
        event: Option<(DedupKey, Option<Vec<u8>>)>,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        Operation::Ingest {
            id: self.config.id,
            registrant: self.config.registrant,
            prior,
            updated: Some(wire::encode(self)?),
            live_until: Some(self.expires),
            declare,
            event: event.map(|(event, body)| (event_key(self.config.id, event), body)),
        }
        .submit(shared, self.config.space, self.config.device)
        .await?;
        Ok(())
    }
}

/// The registration is still its owner's, in the journal and by their current rights.
async fn live<P, J>(shared: &Arc<Shared<P, J>>, hook: &Hook) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let config = &hook.config;
    let authority = authority(shared);
    if shared.now() >= hook.expires
        || authority
            .registration_owner(config.space, config.id)
            .await?
            != Some((config.registrant, RegistrationKind::Webhook))
        || authority
            .registration_removed(config.space, config.id)
            .await?
            .is_some()
        || shared.is_revoked(config.registrant, config.device).await?
    {
        return Err(denied());
    }
    allowed(shared, &hook.owner, config.space).await
}
async fn allowed<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: SpaceId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let rights = crate::session::member_of(shared, caller, space).await?;
    if crate::policy::holds(&rights, Kind::Ingest.right()) {
        Ok(())
    } else {
        Err(denied())
    }
}
async fn load<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    id: RegistrationId,
) -> BrokerResult<(Vec<u8>, Hook)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let bytes = shared
        .journals
        .primary
        .read_register(space, key(id))
        .await?
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(BrokerError::not_found)?;
    let hook = wire::decode(&bytes)?;
    Ok((bytes, hook))
}

pub(crate) async fn request<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    input: IngestHook,
) -> BrokerResult<IngestHookStatus>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let IngestHook { space, action } = input;
    let now = shared.now();
    let id = match &action {
        IngestHookAction::Declare {
            registration,
            sender,
            origin,
            key,
            expires,
            published,
        } => {
            allowed(shared, caller, space).await?;
            if *expires <= now {
                return Err(denied());
            }
            let mut hook = Hook {
                config: IngestConfig {
                    id: *registration,
                    registrant: caller.principal,
                    device: caller.device,
                    space,
                    capability: rtk_proto::CapabilityRef(
                        rtk_crypto::sha256(&wire::encode(&caller.certificate)?).to_vec(),
                    ),
                    origin: origin.clone(),
                },
                sender: *sender,
                published: published.clone(),
                expires: *expires,
                owner: caller.clone(),
                generation: Generation(1),
                keys: Vec::new(),
                pending: Vec::new(),
            };
            let (key, secret) = hook.next_key(shared, Generation(1), *key)?;
            hook.keys.push((key, None));
            // Refused here if anything of it could not be verified under later.
            hook.registration(now)?;
            hook.save(shared, None, true, None).await?;
            shared.member_hooks.open_ingest(*registration, space);
            return Ok(hook.status(secret));
        }
        IngestHookAction::Inspect(id)
        | IngestHookAction::Take(id)
        | IngestHookAction::TakeMore {
            registration: id, ..
        }
        | IngestHookAction::Rotate {
            registration: id, ..
        }
        | IngestHookAction::Sealed {
            registration: id, ..
        } => *id,
    };
    for _ in 0..RACES {
        let (bytes, mut hook) = load(shared, space, id).await?;
        // What is waiting is for the device that registered, and nobody else.
        if hook.config.registrant != caller.principal
            || hook.config.device != caller.device
            || hook.config.space != space
        {
            return Err(BrokerError::not_found());
        }
        if matches!(action, IngestHookAction::Inspect(_)) {
            let mut status = hook.status(None);
            status.removed = authority(shared)
                .registration_removed(space, id)
                .await?
                .is_some();
            return Ok(status);
        }
        if now >= hook.expires {
            forget(shared, space, id).await?;
            return Err(denied());
        }
        live(shared, &hook).await?;
        let mut secret = None;
        let event = match &action {
            IngestHookAction::Take(_) | IngestHookAction::TakeMore { .. } => {
                let mut status = hook.status(None);
                let (wanted, offset) = match &action {
                    IngestHookAction::TakeMore { event, offset, .. } => (Some(event), *offset),
                    _ => (hook.pending.first(), 0),
                };
                if let Some(event) = wanted.filter(|event| hook.pending.contains(event)) {
                    let stored = shared
                        .journals
                        .primary
                        .read_register(space, event_key(id, *event))
                        .await?
                        .ok_or(BrokerError::Failed("ingest event"))?;
                    let mut held: HostVerified = wire::decode(&stored)?;
                    let whole = held.body.len();
                    if whole > PART {
                        let from = usize::try_from(offset).map_or(whole, |at| at.min(whole));
                        held.body = held.body[from..whole.min(from + PART)].to_vec();
                        held.size = u32::try_from(whole).ok();
                    }
                    status.event = Some(held);
                }
                return Ok(status);
            }
            IngestHookAction::Sealed { event, .. } => {
                let before = hook.pending.len();
                hook.pending.retain(|held| held != event);
                if hook.pending.len() == before {
                    return Ok(hook.status(None));
                }
                Some((*event, None))
            }
            IngestHookAction::Rotate { key, .. } => {
                hook.keys.retain(|(_, retired)| {
                    retired
                        .is_none_or(|retired| now < retired.saturating_add(defaults::RETRY_HORIZON))
                });
                if hook.keys.len() >= KEYS {
                    return Err(BrokerError::refused(Outcome::Overloaded));
                }
                let generation = Generation(hook.generation.0 + 1);
                let (key, shown) = hook.next_key(shared, generation, *key)?;
                if hook.keys.iter().any(|(held, _)| *held == key) {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                for (_, retired) in &mut hook.keys {
                    retired.get_or_insert(now);
                }
                hook.keys.insert(0, (key, None));
                hook.generation = generation;
                secret = shown;
                None
            }
            IngestHookAction::Declare { .. } | IngestHookAction::Inspect(_) => {
                return Err(denied());
            }
        };
        match hook.save(shared, Some(bytes), false, event).await {
            // An event arrived meanwhile.
            Err(error) if error.outcome() == Outcome::CasConflict => {}
            result => return result.map(|()| hook.status(secret)),
        }
    }
    Err(BrokerError::refused(Outcome::Overloaded))
}

/// A removed registration keeps nothing a provider sent it.
pub(crate) async fn forget<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    id: RegistrationId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.member_hooks.close_ingest(id);
    loop {
        let (bytes, mut hook) = match load(shared, space, id).await {
            Err(error) if error.outcome() == Outcome::NotFound => return Ok(()),
            loaded => loaded?,
        };
        let event = hook.pending.pop();
        let done = event.is_none();
        let operation = Operation::Ingest {
            id,
            registrant: hook.config.registrant,
            prior: Some(bytes),
            // The last write leaves nothing of the registration either.
            updated: if done {
                None
            } else {
                Some(wire::encode(&hook)?)
            },
            live_until: None,
            declare: false,
            event: event.map(|event| (event_key(id, event), None)),
        };
        match operation.submit(shared, space, hook.config.device).await {
            Ok(_) if done => return Ok(()),
            Ok(_) => {}
            Err(error) if error.outcome() == Outcome::CasConflict => {}
            Err(error) => return Err(error),
        }
    }
}

pub(crate) async fn recover<P, J>(shared: &Arc<Shared<P, J>>, space: SpaceId) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Some(bytes) = shared
        .journals
        .primary
        .read_register(space, index())
        .await?
    {
        for (id, (_, until)) in wire::decode::<crate::ping_hook::Index>(&bytes)? {
            if shared.now() < until {
                shared.member_hooks.open_ingest(id, space);
            } else {
                forget(shared, space, id).await?;
            }
        }
    }
    Ok(())
}

/// The largest event whose sender a live registration here has declared (PRD §25 C1).
pub(crate) async fn largest<P, J>(
    shared: &Arc<Shared<P, J>>,
    id: RegistrationId,
) -> BrokerResult<u64>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let space = shared
        .member_hooks
        .ingest_space(id)
        .ok_or_else(BrokerError::not_found)?;
    let (_, hook) = load(shared, space, id).await?;
    Ok(hook.profile()?.declaration().max_body)
}

/// Take in what a provider posted for `id`: `Ok` once an authentic event is stored, within the time
/// a provider waits for an answer (PRD §25 C1).
pub(crate) async fn receive<P, J>(
    shared: &Arc<Shared<P, J>>,
    id: RegistrationId,
    headers: &http::HeaderMap,
    body: Zeroizing<Vec<u8>>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let deadline = std::time::Duration::from_millis(defaults::INGEST_ACK_DEADLINE.as_millis());
    tokio::time::timeout(deadline, taken_in(shared, id, headers, body))
        .await
        .unwrap_or_else(|_| Err(BrokerError::refused(Outcome::TimedOut)))
}
async fn taken_in<P, J>(
    shared: &Arc<Shared<P, J>>,
    id: RegistrationId,
    headers: &http::HeaderMap,
    body: Zeroizing<Vec<u8>>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let space = shared
        .member_hooks
        .ingest_space(id)
        .ok_or_else(BrokerError::not_found)?;
    let (_, hook) = load(shared, space, id).await?;
    // A provider learns nothing of why a registration ended.
    match live(shared, &hook).await {
        Err(error)
            if matches!(
                error.outcome(),
                Outcome::PolicyDenied | Outcome::NotAdmitted | Outcome::NotFound
            ) =>
        {
            return Err(BrokerError::not_found());
        }
        result => result?,
    }
    let now = shared.now();
    rtk_webhooks::ingest::receive(
        &hook.registration(now)?,
        headers,
        body,
        now,
        &shared.keys.webhook_macs(id),
        &Held { shared, space, id },
        shared.journals.compute(),
    )
    .await
    .map(drop)
    .map_err(mapped)
}
struct Held<'a, P, J> {
    shared: &'a Arc<Shared<P, J>>,
    space: SpaceId,
    id: RegistrationId,
}
impl<P, J> DurableAccept for Held<'_, P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    async fn accept(&self, event: VerifiedIngest) -> rtk_webhooks::Result<Acceptance> {
        let key = event.dedup_key();
        let payload = event.payload();
        let held = HostVerified {
            key,
            event_id: payload.event_id.clone(),
            received_at: payload.received_at,
            body: payload.content.clone(),
            size: None,
        };
        let store = async {
            let stored = wire::encode(&held)?;
            for _ in 0..RACES {
                let (bytes, mut hook) = load(self.shared, self.space, self.id).await?;
                if hook.pending.contains(&key) {
                    return Ok(true);
                }
                if hook.pending.len() >= PENDING {
                    return Err(BrokerError::refused(Outcome::Overloaded));
                }
                hook.pending.push(key);
                match hook
                    .save(
                        self.shared,
                        Some(bytes),
                        false,
                        Some((key, Some(stored.clone()))),
                    )
                    .await
                {
                    Err(error) if error.outcome() == Outcome::CasConflict => {}
                    result => return result.map(|()| false),
                }
            }
            Err(BrokerError::refused(Outcome::Overloaded))
        };
        let duplicate = store.await.map_err(|error: BrokerError| {
            rtk_webhooks::Error::new(error.outcome(), "ingest inbox")
        })?;
        Ok(Acceptance { key, duplicate })
    }
}
