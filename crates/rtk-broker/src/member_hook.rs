//! Member delivery (§17.3). Only the authenticated device can enroll its
//! transport. The broker stores the origin proof alongside that binding.
use crate::{
    BrokerError, BrokerResult,
    context::{Caller, Shared, authority},
    partner_hook::{self, Ask, Place},
    session::{Session, Sessions},
    wire::{self, MemberHookAction, MemberHookStatus},
};
use rtk_crypto::OsRng;
use rtk_env::log::{Step, note};
use rtk_proto::{RegistrationKind, Signed};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore, SequencedTxn, StateTable};
use rtk_types::{DeviceId, DurationMs, Generation, MessageRef, OpClass, Outcome, SpaceId};
use rtk_webhooks::{
    registration::{Kind, Registration, RegistrationChecks, Stance, State},
    workers::{WorkerLimits, Workers},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

pub(crate) struct Service {
    sessions: Weak<Sessions>,
    network: std::sync::OnceLock<rtk_net::Network>,
    workers: Workers,
    active: Mutex<BTreeSet<(SpaceId, DeviceId)>>,
    pinging: Mutex<BTreeSet<(SpaceId, rtk_types::RegistrationId)>>,
    /// The space of each host-terminated ingest registration: a provider's URL names no space.
    ingesting: Mutex<std::collections::BTreeMap<rtk_types::RegistrationId, SpaceId>>,
    /// Devices with hooks in spaces that partners sequence, and where those are kept.
    abroad: Mutex<std::collections::BTreeMap<DeviceId, BTreeSet<SpaceId>>>,
    visits: tokio::sync::Semaphore,
    /// Ingest bodies beyond what every request may bring, which are held whole while judged.
    pub(crate) large_events: tokio::sync::Semaphore,
}

impl Service {
    pub(crate) fn new(
        network: Option<rtk_net::Network>,
        limits: crate::config::Limits,
        sessions: &Arc<Sessions>,
    ) -> BrokerResult<Self> {
        let workers = Workers::new(WorkerLimits {
            total: limits.pool_workers,
            per_sink: 1,
            per_registrant: limits.pool_per_sink,
            max_sinks: limits.max_connections,
            requests_per_minute: 120,
            breaker_failures: 5,
            breaker_cooldown: DurationMs::from_secs(30),
        })
        .map_err(mapped)?;
        Ok(Self {
            sessions: Arc::downgrade(sessions),
            network: network.map(Into::into).unwrap_or_default(),
            workers,
            active: Default::default(),
            pinging: Default::default(),
            ingesting: Default::default(),
            abroad: Default::default(),
            visits: tokio::sync::Semaphore::new(limits.pool_workers),
            large_events: tokio::sync::Semaphore::new(4),
        })
    }

    pub(crate) fn workers(&self) -> &Workers {
        &self.workers
    }
    /// Take the one worker slot of a ping registration; `false` when it is taken.
    pub(crate) fn begin_ping(&self, space: SpaceId, id: rtk_types::RegistrationId) -> bool {
        self.pinging
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((space, id))
    }
    pub(crate) fn end_ping(&self, space: SpaceId, id: rtk_types::RegistrationId) {
        self.pinging
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(space, id));
    }

    pub(crate) fn keep_abroad(&self, device: DeviceId, kept: SpaceId) {
        self.abroad
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(device)
            .or_default()
            .insert(kept);
    }
    /// Whether `outcome` ends a hook kept in `kept` because its owner is not admitted. At a partner the
    /// owner's papers may only have lapsed while the device was away, and it brings new ones.
    pub(crate) fn not_admitted(&self, kept: SpaceId, outcome: &Outcome) -> bool {
        *outcome == Outcome::NotAdmitted
            && !self
                .abroad
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .any(|scopes| scopes.contains(&kept))
    }
    pub(crate) fn abroad_of(&self, device: DeviceId) -> Vec<SpaceId> {
        self.abroad
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device)
            .map(|kept| kept.iter().copied().collect())
            .unwrap_or_default()
    }

    pub(crate) fn open_ingest(&self, id: rtk_types::RegistrationId, space: SpaceId) {
        self.ingesting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, space);
    }
    pub(crate) fn close_ingest(&self, id: rtk_types::RegistrationId) {
        self.ingesting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }
    pub(crate) fn ingest_space(&self, id: rtk_types::RegistrationId) -> Option<SpaceId> {
        self.ingesting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .copied()
    }

    pub(crate) fn network(
        &self,
        clock: Arc<dyn rtk_env::Clock>,
    ) -> BrokerResult<&rtk_net::Network> {
        if let Some(net) = self.network.get() {
            return Ok(net);
        }
        let net = rtk_net::Network::https(&[], &[], &[], clock)
            .map_err(|e| BrokerError::from_outcome(&e))?;
        Ok(self.network.get_or_init(|| net))
    }
}

pub(crate) fn mapped(e: rtk_webhooks::Error) -> BrokerError {
    BrokerError::from_outcome(&e)
}
pub(crate) fn denied() -> BrokerError {
    BrokerError::refused(Outcome::PolicyDenied)
}

#[derive(Serialize, Deserialize)]
struct Binding {
    registration: Registration,
    certificate: Signed<rtk_proto::DeviceCertificate>,
    credential: Signed<rtk_proto::PrincipalCredential>,
}

fn key(device: DeviceId) -> rtk_proto::DedupKey {
    wire::state_key("member-delivery", device.as_bytes())
}
fn index() -> rtk_proto::DedupKey {
    wire::state_key("member-delivery-index", &[])
}

async fn live<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    binding: &Binding,
    ask: Ask,
) -> BrokerResult<partner_hook::HookFacts>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let id = binding.registration.config().id;
    let owner = binding.owner();
    partner_hook::live(shared, place, id, Kind::MemberDelivery, &owner, ask).await
}

pub(crate) enum Operation {
    Save {
        prior: Option<Vec<u8>>,
        updated: Vec<u8>,
        active_until: Option<rtk_types::Timestamp>,
        declaration: Option<(rtk_types::RegistrationId, rtk_types::PrincipalId)>,
    },
    Cursor(Vec<(MessageRef, bool)>),
    /// The papers of a member with hooks at a partner.
    Owner(Box<Caller>),
    /// A hook at a partner ended.
    Removed(rtk_types::RegistrationId),
    /// A ping registration's state, indexed while it is live.
    Ping {
        id: rtk_types::RegistrationId,
        registrant: rtk_types::PrincipalId,
        prior: Option<Vec<u8>>,
        updated: Vec<u8>,
        live_until: Option<rtk_types::Timestamp>,
        declare: bool,
    },
    /// A host-terminated ingest registration's state, with the one event it took in or let go.
    Ingest {
        id: rtk_types::RegistrationId,
        registrant: rtk_types::PrincipalId,
        prior: Option<Vec<u8>>,
        updated: Option<Vec<u8>>,
        live_until: Option<rtk_types::Timestamp>,
        declare: bool,
        event: Option<(rtk_proto::DedupKey, Option<Vec<u8>>)>,
    },
}

type Index = std::collections::BTreeMap<DeviceId, rtk_types::Timestamp>;

impl Operation {
    pub(crate) fn stores_event(&self) -> bool {
        matches!(
            self,
            Self::Ingest {
                event: Some((_, Some(_))),
                ..
            }
        )
    }

    pub(crate) async fn submit<P, J>(
        self,
        shared: &Arc<Shared<P, J>>,
        place: Place,
        device: DeviceId,
    ) -> BrokerResult<rtk_types::Seq>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        self.submit_to(shared, place.kept, place.is_abroad(), device)
            .await
    }

    pub(crate) async fn submit_to<P, J>(
        self,
        shared: &Arc<Shared<P, J>>,
        kept: SpaceId,
        abroad: bool,
        device: DeviceId,
    ) -> BrokerResult<rtk_types::Seq>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        crate::session::ask(
            DurationMs::from_millis(shared.limits.retry_after_ms),
            crate::space::handle(shared, kept),
            |reply| crate::space::Command::MemberTransport {
                device,
                abroad,
                operation: self,
                reply,
            },
        )
        .await
    }

    // Check the prior declaration inside the actor. Another request may have
    // observed the staged binding before its authority append completed.
    pub(crate) async fn declaration<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        space: SpaceId,
        device: DeviceId,
    ) -> BrokerResult<Option<rtk_proto::AuthorityEvent>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        if let Self::Ping {
            id,
            registrant,
            declare: true,
            ..
        }
        | Self::Ingest {
            id,
            registrant,
            declare: true,
            ..
        } = self
        {
            return Ok(Some(rtk_proto::AuthorityEvent::RegistrationDeclared {
                device: Some(device),
                space,
                registration: *id,
                registrant: *registrant,
                kind: RegistrationKind::Webhook,
            }));
        }
        if let Self::Removed(registration) = self {
            return Ok(Some(rtk_proto::AuthorityEvent::RegistrationRemoved {
                space,
                registration: *registration,
                kind: RegistrationKind::Webhook,
            }));
        }
        let Self::Save {
            prior,
            declaration: Some((registration, registrant)),
            ..
        } = self
        else {
            return Ok(None);
        };
        let auth = authority(shared);
        if let Some(old) = prior.as_deref().map(wire::decode::<Binding>).transpose()? {
            let cfg = old.registration.config();
            if old.registration.state(shared.now()) != State::Removed
                && auth.registration_removed(space, cfg.id).await?.is_none()
                && auth.registration_owner(space, cfg.id).await?.is_some()
            {
                return Err(BrokerError::refused(Outcome::CasConflict));
            }
        }
        Ok(Some(rtk_proto::AuthorityEvent::RegistrationDeclared {
            device: Some(device),
            space,
            registration: *registration,
            registrant: *registrant,
            kind: RegistrationKind::Webhook,
        }))
    }

    /// Only the space actor can call this, with its current writer transaction.
    pub(crate) async fn apply<T: SequencedTxn>(
        self,
        mut tx: T,
        device: DeviceId,
        now: rtk_types::Timestamp,
        limit: usize,
    ) -> BrokerResult<rtk_types::Seq> {
        match self {
            Self::Save {
                prior,
                updated,
                active_until,
                ..
            } => {
                if tx.get(StateTable::Registers, key(device)).await? != prior {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                let mut devices: Index = tx
                    .get(StateTable::Registers, index())
                    .await?
                    .as_deref()
                    .map(wire::decode)
                    .transpose()?
                    .unwrap_or_default();
                devices.retain(|d, expires| *expires > now && *d != device);
                if let Some(until) = active_until {
                    if devices.len() >= limit {
                        return Err(BrokerError::refused(Outcome::Overloaded));
                    }
                    devices.insert(device, until);
                }
                tx.put(StateTable::Registers, index(), wire::encode(&devices)?)
                    .await?;
                tx.put(StateTable::Registers, key(device), updated).await?;
                tx.commit().await?;
                Ok(rtk_types::Seq(0))
            }
            Self::Ping {
                id,
                registrant,
                prior,
                updated,
                live_until,
                ..
            } => {
                use crate::ping_hook;
                if tx.get(StateTable::Registers, ping_hook::key(id)).await? != prior {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                list(
                    &mut tx,
                    ping_hook::index(),
                    id,
                    live_until.map(|until| (registrant, until)),
                    now,
                    limit,
                )
                .await?;
                tx.put(StateTable::Registers, ping_hook::key(id), updated)
                    .await?;
                tx.commit().await?;
                Ok(rtk_types::Seq(0))
            }
            Self::Ingest {
                id,
                registrant,
                prior,
                updated,
                live_until,
                event,
                ..
            } => {
                use crate::ingest_hook;
                let table = StateTable::Registers;
                if tx.get(table, ingest_hook::key(id)).await? != prior {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                list(
                    &mut tx,
                    ingest_hook::index(),
                    id,
                    live_until.map(|until| (registrant, until)),
                    now,
                    limit,
                )
                .await?;
                for (key, value) in std::iter::once((ingest_hook::key(id), updated)).chain(event) {
                    match value {
                        Some(value) => tx.put(table, key, value).await?,
                        None => tx.delete(table, key).await?,
                    }
                }
                tx.commit().await?;
                Ok(rtk_types::Seq(0))
            }
            Self::Owner(owner) => {
                let table = StateTable::Registers;
                let key = partner_hook::owners_key();
                let stored = tx.get(table, key).await?;
                let owners = partner_hook::with_owner(stored.as_deref(), *owner, now, limit)?;
                tx.put(table, key, owners).await?;
                tx.commit().await?;
                Ok(rtk_types::Seq(0))
            }
            Self::Removed(id) => {
                list(&mut tx, crate::ping_hook::index(), id, None, now, limit).await?;
                tx.commit().await?;
                Ok(rtk_types::Seq(0))
            }
            Self::Cursor(targets) => {
                for (target, carries_body) in targets {
                    let stored = tx
                        .ciphertext(target.seq)
                        .await?
                        .ok_or(BrokerError::refused(Outcome::BurnedBeforeDelivery))?;
                    let record = wire::LogRecord::decode(&stored)?;
                    if record.digest()? != target.header_digest {
                        return Err(denied());
                    }
                    // Only ordinary messages have a per-device burn history.
                    if carries_body && matches!(record, wire::LogRecord::Message(_)) {
                        let bytes = tx
                            .get(
                                StateTable::Registers,
                                crate::delivery_outcome::key(target.seq),
                            )
                            .await?
                            .ok_or_else(denied)?;
                        let history: crate::delivery_outcome::DeliveryHistory =
                            wire::decode(&bytes)?;
                        if history.target != target
                            || history.burned
                            || !history.delivered.contains(&device)
                        {
                            return Err(BrokerError::refused(Outcome::BurnedBeforeDelivery));
                        }
                    }
                }
                Ok(tx.get_cursor(device).await?.unwrap_or(rtk_types::Seq(0)))
            }
        }
    }
}

/// Keep the live registrations of one mechanism in a space, bounded per space and per registrant.
async fn list<T: SequencedTxn>(
    tx: &mut T,
    index: rtk_proto::DedupKey,
    id: rtk_types::RegistrationId,
    live: Option<(rtk_types::PrincipalId, rtk_types::Timestamp)>,
    now: rtk_types::Timestamp,
    limit: usize,
) -> BrokerResult<()> {
    let mut listed: crate::ping_hook::Index = tx
        .get(StateTable::Registers, index)
        .await?
        .as_deref()
        .map(wire::decode)
        .transpose()?
        .unwrap_or_default();
    listed.retain(|held, (_, expires)| *expires > now && *held != id);
    if let Some((registrant, until)) = live {
        if listed.len() >= limit
            || listed
                .values()
                .filter(|(owner, _)| *owner == registrant)
                .count()
                >= crate::ping_hook::PER_REGISTRANT
        {
            return Err(BrokerError::refused(Outcome::Overloaded));
        }
        listed.insert(id, (registrant, until));
    }
    tx.put(StateTable::Registers, index, wire::encode(&listed)?)
        .await?;
    Ok(())
}

impl Binding {
    fn owner(&self) -> Caller {
        let certificate = &self.certificate.statement;
        Caller {
            device: certificate.device,
            principal: certificate.principal,
            org: self.credential.statement.org,
            key: certificate.device_key,
            probationary: false,
            certificate: self.certificate.clone(),
            credential: self.credential.clone(),
        }
    }

    async fn save<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        place: Place,
        prior: Option<Vec<u8>>,
        active: bool,
        declare: bool,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let config = self.registration.config();
        Operation::Save {
            prior,
            updated: wire::encode(self)?,
            active_until: active.then_some(config.expires),
            declaration: declare.then_some((config.id, config.registrant)),
        }
        .submit(shared, place, config.device)
        .await?;
        Ok(())
    }

    fn status(&self, now: rtk_types::Timestamp) -> MemberHookStatus {
        let reg = &self.registration;
        let cfg = reg.config();
        MemberHookStatus {
            registration: cfg.id,
            sink_url: cfg.sink_url.clone(),
            expires: cfg.expires,
            state: reg.state(now),
            internal_exception: reg.internal_exception().map(str::to_owned),
            challenge: reg.pending_challenge(now).map(|c| wire::OriginChallenge {
                url: c.url(),
                token: c.token().to_owned(),
            }),
        }
    }
}

pub(crate) async fn request<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    place: Place,
    action: MemberHookAction,
) -> BrokerResult<MemberHookStatus>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let Place { space, kept } = place;
    let device = caller.device;
    let auth = authority(shared);
    let service = &shared.member_hooks;
    let prior = shared
        .journals
        .primary
        .read_register(kept, key(device))
        .await?;
    let existing = prior.as_deref().map(wire::decode::<Binding>).transpose()?;
    let now = shared.now();
    match action {
        MemberHookAction::Declare { sink_url, expires } => {
            partner_hook::allowed(shared, place, Kind::MemberDelivery, caller).await?;
            let mut bytes = [0; 16];
            rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            let id = rtk_types::RegistrationId::from_bytes(bytes);
            let config = rtk_webhooks::registration::Config {
                id,
                kind: Kind::MemberDelivery,
                registrant: caller.principal,
                device,
                space,
                operator: None,
                infrastructure: None,
                space_handle: id.to_string(),
                sink_url,
                sink_generation: Generation(1),
                capability: rtk_proto::CapabilityRef(
                    rtk_crypto::sha256(&wire::encode(&caller.certificate)?).to_vec(),
                ),
                scope: rtk_webhooks::registration::EffectScope::Notify,
                stance: Stance::AtMostOnce,
                selector: "all".into(),
                expires,
                signing_mode: rtk_webhooks::SigningMode::Ed25519,
            };
            let checks = RegistrationChecks {
                right: Ok(()),
                space_allows: Ok(()),
                standing_approval: Err(Outcome::PolicyDenied),
                scope_right_and_approval: Err(Outcome::PolicyDenied),
                own_device: true,
            };
            let mut registration =
                Registration::propose(config, checks, service.network(shared.clock.clone())?, now)
                    .await
                    .map_err(mapped)?;
            registration
                .bind_member(device, shared.now())
                .map_err(mapped)?;
            registration
                .challenge(shared.keys.signing(), None, &mut OsRng, shared.now())
                .map_err(mapped)?;
            let binding = Binding {
                registration,
                certificate: caller.certificate.clone(),
                credential: caller.credential.clone(),
            };
            // A staged binding cannot deliver or be verified until its ownership
            // is journaled. Retry can replace an interrupted, unowned stage.
            partner_hook::declare(shared, place, id, Kind::MemberDelivery, caller).await?;
            binding.save(shared, place, prior, false, true).await?;
            Ok(binding.status(shared.now()))
        }
        MemberHookAction::Inspect | MemberHookAction::Verify(_) => {
            let mut binding = existing.ok_or_else(BrokerError::not_found)?;
            let cfg = binding.registration.config();
            if cfg.registrant != caller.principal
                || cfg.device != device
                || cfg.space != space
                || matches!(action,MemberHookAction::Verify(id) if id!=cfg.id)
                || auth.registration_owner(kept, cfg.id).await?
                    != Some((caller.principal, RegistrationKind::Webhook))
            {
                return Err(BrokerError::not_found());
            }
            if matches!(action, MemberHookAction::Inspect) {
                let mut status = binding.status(now);
                if auth.registration_removed(kept, cfg.id).await?.is_some() {
                    status.state = State::Removed;
                    status.challenge = None;
                }
                return Ok(status);
            }
            live(shared, place, &binding, Ask::Standing).await?;
            if binding.registration.pending_challenge(now).is_some() {
                binding
                    .registration
                    .verify_challenge(
                        service.network(shared.clock.clone())?,
                        &service.workers,
                        shared.clock.as_ref(),
                    )
                    .await
                    .map_err(mapped)?;
            } else if binding.registration.challenge_due(now) {
                binding
                    .registration
                    .challenge(shared.keys.signing(), None, &mut OsRng, now)
                    .map_err(mapped)?;
            }
            live(shared, place, &binding, Ask::Standing).await?;
            let status = binding.status(shared.now());
            let active = status.state == State::Verified;
            binding.save(shared, place, prior, active, false).await?;
            if active {
                activate(shared, kept, device);
            }
            Ok(status)
        }
    }
}
pub(crate) async fn recover<P, J>(shared: &Arc<Shared<P, J>>, kept: SpaceId) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Some(bytes) = shared.journals.primary.read_register(kept, index()).await? {
        for (device, until) in wire::decode::<Index>(&bytes)? {
            if shared.now() < until {
                activate(shared, kept, device);
            }
        }
    }
    Ok(())
}

fn activate<P, J>(shared: &Arc<Shared<P, J>>, kept: SpaceId, device: DeviceId)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use rtk_types::HasOutcome;
    if !shared
        .member_hooks
        .active
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((kept, device))
    {
        return;
    }
    let broker = shared.clone();
    shared.tracker.spawn(async move {
        let mut delay = Duration::from_secs(5);
        loop {
            let result = tokio::select! {
                ()=broker.cancel.cancelled()=>break,
                permit=broker.member_hooks.visits.acquire()=>{
                    let Ok(_permit)=permit else {break;};
                    visit(&broker,kept,device).await
                }
            };

            let online = match result {
                Ok(None) => break,
                Ok(Some(online)) => online,
                Err(ref e)
                    if e.outcome() == Outcome::NotFound
                        || broker.member_hooks.not_admitted(kept, &e.outcome()) =>
                {
                    note!(
                        Warn,
                        Step::Delivery,
                        "member transport ends: no longer authorized",
                        space = kept,
                        device,
                        outcome = e.outcome()
                    );
                    break;
                }
                // `visit` ends what was removed or revoked. A role can give the right back.
                Err(ref e) if e.outcome() == Outcome::PolicyDenied => {
                    note!(
                        Debug,
                        Step::Delivery,
                        "member transport waits for its right",
                        space = kept,
                        outcome = Outcome::PolicyDenied
                    );
                    false
                }
                Err(e) => {
                    note!(
                        Warn,
                        Step::Delivery,
                        "member transport failed; tried again after the wait",
                        space = kept,
                        device,
                        wait = delay,
                        outcome = e.outcome()
                    );
                    false
                }
            };
            tokio::select! {
                ()=broker.cancel.cancelled()=>break,
                ()=tokio::time::sleep(delay)=>{}
            }
            if !online {
                delay = (delay * 2).min(Duration::from_secs(3600));
            } else {
                delay = Duration::from_secs(5);
            }
        }
        broker
            .member_hooks
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(kept, device));
    });
}

// Each retry starts from the device's authenticated cursor and passes through
// the ordinary session delivery fence again. Never retain a ciphertext for retry.
async fn visit<P, J>(
    shared: &Arc<Shared<P, J>>,
    kept: SpaceId,
    device: DeviceId,
) -> BrokerResult<Option<bool>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(bytes) = shared
        .journals
        .primary
        .read_register(kept, key(device))
        .await?
    else {
        return Ok(None);
    };
    let mut binding: Binding = wire::decode(&bytes)?;
    let cfg = binding.registration.config();
    if cfg.device != device {
        return Err(denied());
    }
    let place = Place {
        space: cfg.space,
        kept,
    };
    if binding.registration.state(shared.now()) != State::Verified
        || partner_hook::ended(shared, kept, cfg.id, &binding.owner()).await?
    {
        binding
            .save(shared, place, Some(bytes), false, false)
            .await?;
        return Ok(None);
    }
    let now = shared.now();
    let address = (cfg.registrant, device);
    if binding.registration.challenge_due(now)
        && binding.registration.pending_challenge(now).is_none()
    {
        binding
            .registration
            .challenge(shared.keys.signing(), None, &mut OsRng, now)
            .map_err(mapped)?;
        binding
            .save(shared, place, Some(bytes), true, false)
            .await?;
    }
    if shared.hub.is_online(address) {
        return Ok(Some(true));
    }
    live(shared, place, &binding, Ask::Standing).await?;
    let sessions = shared.member_hooks.sessions.upgrade().ok_or_else(denied)?;
    let owner = partner_hook::owner(shared, place, binding.owner()).await?;
    let session = sessions
        .socketless(shared, owner.certificate, owner.credential)
        .await?;
    let result = tokio::select! {
        result=deliver(shared,&session,place,&binding)=>result,
        ()=session.closer.closed()=>Ok(()),
        ()=shared.cancel.cancelled()=>Ok(())
    };
    sessions.end(shared, &session);
    result.map(|()| Some(false))
}

/// When the first of `messages`, each a header and when it was delivered, passes a ceiling: its own or the
/// one that the space has now, `policy`. While a legal hold is pending this may be too early, and then the
/// next visit delivers it.
fn ends(
    policy: Option<(Generation, rtk_types::RetentionClass)>,
    messages: &[(rtk_proto::PublicHeader, rtk_types::Timestamp)],
) -> BrokerResult<Option<rtk_types::Timestamp>> {
    let mut first = None;
    for (header, delivered_at) in messages {
        // A commit stays: nobody could follow the group past it.
        if header.op_class == OpClass::Membership {
            continue;
        }
        let end = crate::space::retention_envelope(header, policy, None)
            .ceiling_at(*delivered_at)
            .map_err(|error| BrokerError::from_outcome(&error))?;
        first = first.into_iter().chain(end).min();
    }
    Ok(first)
}

async fn deliver<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Arc<Session>,
    place: Place,
    binding: &Binding,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use rtk_webhooks::member::{MemberDelivery, MemberStatus, SessionBinding};
    let cfg = binding.registration.config();
    let space = cfg.space;
    let after = live(shared, place, binding, Ask::Deliver(Vec::new()))
        .await?
        .seq;
    let cursor = rtk_proto::Cursor { space, after };
    if place.is_abroad() {
        crate::session::resume_abroad(shared, session, cursor).await?;
    } else {
        session.subscribe(shared, cursor).await?;
    }
    // What a partner sequences comes over its link, a frame at a time.
    let quiet = Duration::from_secs(if place.is_abroad() { 2 } else { 0 });
    let service = &shared.member_hooks;
    let network = service.network(shared.clock.clone())?;
    let origin = rtk_net::Destination::parse(&cfg.sink_url)
        .map_err(|_| denied())?
        .origin()
        .as_str()
        .to_owned();
    let mut batch = 0;
    loop {
        if session.ended(shared.now()).is_some() {
            return Ok(());
        }
        let frames = session
            .ready_frames(shared, shared.limits.catch_up_page)
            .await?;
        if frames.is_empty() {
            // Catch-up has separate notice, item and tail passes. An empty
            // page can end just the notice pass, with items still pending.
            if session.delivery_pending().await {
                tokio::time::sleep(crate::session::DELIVERY_RETRY).await;
                continue;
            }
            let wait = match batch {
                0 => Duration::from_secs(10),
                _ if quiet.is_zero() => return Ok(()),
                _ => quiet,
            };
            if let Ok(Some(item)) = tokio::time::timeout(wait, session.next_live()).await {
                session.absorb(item).await;
                continue;
            }
            return Ok(());
        }
        let mut frames = frames.into_iter().peekable();
        while frames.peek().is_some() {
            let mut page = Vec::new();
            let mut targets = Vec::new();
            let mut messages = Vec::new();
            // A batch adds its session ID, number and length to the RCE frames.
            let mut size = 64usize;
            while let Some(next) = frames.peek() {
                let encoded = rtk_codec::to_vec(next)?.len();
                if !page.is_empty() && size.saturating_add(encoded) > rtk_proto::MAX_FRAME_LEN {
                    break;
                }
                let Some(frame) = frames.next() else { break };

                let mut carries_body = false;
                let annotation = if frame.is::<rtk_proto::Deliver>() {
                    let message: rtk_proto::Deliver = frame.open()?;
                    let annotation = message.annotation.statement;
                    // The session emitted this frame. An empty delivery advances the
                    // chain without any right to the body or a delivery of that body.
                    carries_body = !message.mls.is_empty();
                    if carries_body {
                        messages.push((message.header.statement, annotation.delivered_at));
                    } else {
                        note!(
                            Debug,
                            Step::Delivery,
                            "webhook advances by header alone",
                            space,
                            seq = annotation.seq
                        );
                    }
                    annotation
                } else if frame.is::<wire::NoticeDeliver>() {
                    frame.open::<wire::NoticeDeliver>()?.annotation.statement
                } else if frame.is::<wire::WelcomeDeliver>() {
                    frame.open::<wire::WelcomeDeliver>()?.annotation.statement
                } else {
                    continue;
                };
                if annotation.space != space {
                    return Err(denied());
                }
                size = size.saturating_add(encoded);
                targets.push((annotation.message_ref(), carries_body));
                page.push(frame);
            }
            let Some(last) = targets.iter().map(|(t, _)| t.seq).max() else {
                continue;
            };
            let Some(first) = targets.iter().map(|(t, _)| t.seq).min() else {
                continue;
            };
            batch += 1;
            let mut nonce = [0; 16];
            rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
            let result = shared
                .pools
                .get(crate::PoolClass::Webhooks)
                .run(origin.as_bytes(), async {
                    // The space's ceiling may have been lowered while this waited.
                    let facts = live(shared, place, binding, Ask::Deliver(targets)).await?;
                    let current = facts.seq;
                    if current >= first {
                        return Ok(MemberStatus::CursorAdvanced);
                    }
                    let until = ends(facts.retention, &messages)?;
                    let delivery = MemberDelivery::new(
                        &binding.registration,
                        rtk_proto::FrameBatch {
                            session: session.id,
                            batch,
                            frames: page,
                        },
                        SessionBinding {
                            principal: cfg.registrant,
                            device: cfg.device,
                            session: session.id,
                            broker_key: shared.keys.verifying_key(),
                            expires: session.expires,
                        },
                        last,
                        until.map_or(cfg.expires, |at| at.min(cfg.expires)),
                    )
                    .map_err(mapped)?;
                    delivery
                        .send(
                            &binding.registration,
                            network,
                            &service.workers,
                            shared.keys.signing(),
                            current,
                            false,
                            Ok(()),
                            shared.clock.as_ref(),
                            shared.journals.compute(),
                            nonce,
                        )
                        .await
                        .map_err(mapped)
                })
                .await??;

            if result != MemberStatus::Received {
                return Ok(());
            }
        }
    }
}
