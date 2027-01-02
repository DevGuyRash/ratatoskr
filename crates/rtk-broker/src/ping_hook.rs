//! Ping webhooks (PRD §17.3 "Ping webhook", §10.6, §25 C1): "something happened, up to here",
//! to an HTTPS sink a member registered. The broker holds no content, so a ping carries none.
//!
//! One ping per registration is outstanding at a time and stands for everything sequenced since
//! the last one the sink took, so a slow sink is told once and never flooded. It is stored before
//! it is first sent and keeps its ID and bytes on every retry; only its timestamp and signature
//! are fresh. The sink's keys are the broker's own, a new one for each generation.
use crate::{
    BrokerError, BrokerResult,
    context::{Caller, Shared, authority},
    keys::new_webhook_key,
    member_hook::{Operation, mapped},
    partner_hook::{self, Ask, HookFacts, Place},
    wire::{self, PingHookAction, PingHookStatus},
};
use rtk_crypto::OsRng;
use rtk_env::log::{Step, note};
use rtk_proto::{DedupKey, Scope};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{
    Generation, HasOutcome, Kind as MessageKind, Outcome, PrincipalId, RegistrationId,
    SecretHandleId, Seq, SpaceId, Timestamp, WakeLevel, defaults,
};
use rtk_webhooks::{
    WebhookSigner,
    cloudevents::PingData,
    event::{EventId, FrozenEvent},
    records::DeadLettered,
    registration::{Config, EffectScope, Kind, Registration, RegistrationChecks, Stance, State},
    signing::SigningMode,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

/// Live ping registrations one member may hold in one space.
pub(crate) const PER_REGISTRANT: usize = 16;
/// Dead-letter records a registration keeps for its registrant.
const DEAD_LETTERS: usize = 32;
/// Log positions read at once while looking for activity.
const PAGE: usize = 64;
/// How long a round waits before it looks again.
const ROUND: Duration = Duration::from_secs(5);
const LONGEST_ROUND: Duration = Duration::from_secs(60);

/// Live registrations of one space: who holds each, and until when.
pub(crate) type Index = BTreeMap<RegistrationId, (PrincipalId, Timestamp)>;

pub(crate) fn key(id: RegistrationId) -> DedupKey {
    wire::state_key("ping-hook", id.as_bytes())
}
pub(crate) fn index() -> DedupKey {
    wire::state_key("ping-hook-index", &[])
}

#[derive(Serialize, Deserialize)]
struct Hook {
    registration: Registration,
    /// Who registered it: their current rights are read again on every round.
    owner: Caller,
    generation: Generation,
    /// The key that signs, and earlier ones a sink may still pin, with when they retired.
    key: SecretHandleId,
    retired: Vec<(SecretHandleId, Timestamp)>,
    /// Everything through here has been pinged about.
    cursor: Seq,
    pending: Option<Ping>,
    dead: Vec<DeadLettered>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_delivery: Option<rtk_proto::Signed<rtk_proto::Receipt>>,
    /// What the registrant added to a ping (§17.3), which its sink then holds.
    kind: bool,
    wake_granted: bool,
}
/// The one outstanding ping.
#[derive(Serialize, Deserialize)]
struct Ping {
    #[serde(with = "serde_bytes")]
    event: Vec<u8>,
    digest: [u8; 32],
    created: Timestamp,
    /// The activity it stands for: after `cursor`, through here.
    through: Seq,
    failures: u32,
    due: Timestamp,
}

/// §10.6 has no member request or lease for a ping. The broker signs for
/// itself under the sequencer fence. No sink address, payload or response is
/// copied to the evidence stream that members synchronize.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Evidence {
    pub space: SpaceId,
    pub registration: RegistrationId,
    event: EventId,
    through: Seq,
    pub generation: Generation,
    commitment: [u8; 32],
    possible_duplicates: u64,
    at: Timestamp,
    status: Status,
    executor: rtk_crypto::VerifyingKey,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Status {
    Started,
    Delivered,
    Unknown,
}

impl rtk_proto::Statement for Evidence {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.ping-evidence/1",
            rtk_crypto::KeyClass::Broker,
        )
    }
}

impl Evidence {
    pub(crate) fn response(&self) -> Option<(RegistrationId, Timestamp)> {
        (self.status == Status::Delivered).then_some((self.registration, self.at))
    }

    pub(crate) fn dedup(&self) -> BrokerResult<DedupKey> {
        Ok(wire::state_key(
            "ping-evidence",
            &wire::encode(&(
                self.registration,
                &self.event,
                self.possible_duplicates,
                self.status == Status::Started,
            ))?,
        ))
    }

    pub(crate) fn from_entry(entry: &rtk_proto::JournalEntry) -> BrokerResult<Option<Self>> {
        let Ok(signed) = wire::decode::<rtk_proto::Signed<Self>>(entry.body()) else {
            return Ok(None);
        };
        let record = signed.verify(&signed.statement.executor)?;
        if entry.scope() != Scope::Space(record.space)
            || entry.dedup_key() != record.dedup()?
            || entry.generation() != record.generation
        {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        Ok(Some(signed.statement))
    }
}

pub(crate) fn report_key(id: RegistrationId) -> DedupKey {
    wire::state_key("ping-report", id.as_bytes())
}

impl Hook {
    fn delivered(
        &mut self,
        evidence: &Evidence,
        broker: rtk_proto::BrokerId,
        key: &rtk_crypto::SigningKey,
    ) -> BrokerResult<()> {
        rtk_env::failpoint!("broker.after_ping_evidence")
            .map_err(|_| BrokerError::refused(Outcome::OutcomeUnknown { reason: None }))?;
        let receipt = rtk_proto::Receipt::new(
            rtk_proto::ReceiptKind::WebhookDelivered,
            rtk_proto::ReceiptSubject::Ping {
                registration: evidence.registration,
                possible_duplicates: Some(evidence.possible_duplicates),
                event: evidence.event.as_str().to_owned(),
            },
            rtk_proto::Issuer::Broker(broker),
            evidence.at,
        )?;
        self.last_delivery = Some(rtk_proto::Signed::sign(receipt, key)?);
        self.cursor = evidence.through;
        self.pending = None;
        Ok(())
    }

    fn dead_letter(
        &mut self,
        registration: RegistrationId,
        event: &FrozenEvent,
        at: Timestamp,
        possible_duplicates: u64,
        through: Seq,
    ) {
        self.dead.push(DeadLettered {
            registration,
            event: event.id().clone(),
            at,
            possible_duplicates,
        });
        self.dead
            .drain(..self.dead.len().saturating_sub(DEAD_LETTERS));
        self.cursor = through;
        self.pending = None;
    }

    async fn save<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        place: Place,
        prior: Option<Vec<u8>>,
        declare: bool,
    ) -> BrokerResult<Vec<u8>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let config = self.registration.config();
        let updated = wire::encode(self)?;
        Operation::Ping {
            id: config.id,
            registrant: config.registrant,
            prior,
            updated: updated.clone(),
            live_until: (self.registration.state(shared.now()) != State::Removed)
                .then_some(config.expires),
            declare,
        }
        .submit(shared, place, config.device)
        .await?;
        Ok(updated)
    }

    fn signer<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        key: SecretHandleId,
    ) -> BrokerResult<WebhookSigner> {
        let config = self.registration.config();
        match config.signing_mode {
            SigningMode::Ed25519 => shared.keys.webhook_signer(config.id, key),
            SigningMode::CompatHmac => Ok(WebhookSigner::CompatHmac(key)),
        }
    }
    /// Ask the origin to prove itself with a token that names the key which signs now.
    fn challenge<P, J>(&mut self, shared: &Arc<Shared<P, J>>, now: Timestamp) -> BrokerResult<()> {
        let key = match self.signer(shared, self.key)? {
            WebhookSigner::Ed25519(key) => Some(key.verifying_key().to_bytes()),
            WebhookSigner::CompatHmac(_) => None,
        };
        self.registration
            .challenge(shared.keys.signing(), key, &mut OsRng, now)
            .map(drop)
            .map_err(mapped)
    }
    /// The status that answers a new key: the one time its shared secret is shown.
    fn revealed<P, J>(&self, shared: &Arc<Shared<P, J>>) -> BrokerResult<PingHookStatus>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let mut status = self.status(shared)?;
        let config = self.registration.config();
        if config.signing_mode == SigningMode::CompatHmac {
            status.secret = Some(shared.keys.webhook_secret(config.id, self.key)?.to_string());
        }
        Ok(status)
    }

    fn status<P, J>(&self, shared: &Arc<Shared<P, J>>) -> BrokerResult<PingHookStatus>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let now = shared.now();
        let registration = &self.registration;
        let config = registration.config();
        Ok(PingHookStatus {
            registration: config.id,
            sink_url: config.sink_url.clone(),
            generation: self.generation,
            expires: config.expires,
            state: registration.state(now),
            internal_exception: registration.internal_exception().map(str::to_owned),
            challenge: registration
                .pending_challenge(now)
                .map(|challenge| wire::OriginChallenge {
                    url: challenge.url(),
                    token: challenge.token().to_owned(),
                }),
            // A shared secret has no public part to pin.
            keys: std::iter::once(self.key)
                .chain(self.retired.iter().rev().map(|(key, _)| *key))
                .filter_map(|key| match self.signer(shared, key) {
                    Ok(WebhookSigner::Ed25519(key)) => Some(Ok(key.verifying_key().to_bytes())),
                    Ok(WebhookSigner::CompatHmac(_)) => None,
                    Err(error) => Some(Err(error)),
                })
                .collect::<BrokerResult<_>>()?,
            secret: None,
            retrying: self.pending.as_ref().map_or(0, |ping| ping.failures),
            dead: self.dead.clone(),
            last_delivery: self.last_delivery.clone(),
        })
    }
}

async fn live<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    hook: &Hook,
    ask: Ask,
) -> BrokerResult<HookFacts>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let id = hook.registration.config().id;
    partner_hook::live(shared, place, id, Kind::Ping, &hook.owner, ask).await
}

pub(crate) async fn request<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    place: Place,
    action: PingHookAction,
) -> BrokerResult<PingHookStatus>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let Place { space, kept } = place;
    let network = || shared.member_hooks.network(shared.clock.clone());
    let now = shared.now();
    let id = match action {
        PingHookAction::Declare {
            registration: id,
            sink_url,
            expires,
            signing,
            kind,
            wake_granted,
        } => {
            partner_hook::allowed(shared, place, Kind::Ping, caller).await?;
            let config = Config {
                id,
                kind: Kind::Ping,
                registrant: caller.principal,
                device: caller.device,
                space,
                // Opaque to the sink: it names this registration and no space.
                operator: None,
                infrastructure: None,
                space_handle: id.to_string(),
                sink_url,
                sink_generation: Generation(1),
                capability: rtk_proto::CapabilityRef(
                    rtk_crypto::sha256(&wire::encode(&caller.certificate)?).to_vec(),
                ),
                scope: EffectScope::Notify,
                stance: Stance::DuplicateTolerant,
                selector: "all".into(),
                expires,
                signing_mode: signing,
            };
            let checks = RegistrationChecks {
                right: Ok(()),
                space_allows: Ok(()),
                standing_approval: Err(Outcome::PolicyDenied),
                scope_right_and_approval: Err(Outcome::PolicyDenied),
                own_device: true,
            };
            let mut registration = Registration::propose(config, checks, network()?, now)
                .await
                .map_err(mapped)?;
            registration.bind_ping(caller.device, now).map_err(mapped)?;
            let mut hook = Hook {
                registration,
                owner: caller.clone(),
                generation: Generation(1),
                key: new_webhook_key(),
                retired: Vec::new(),
                cursor: Seq(0),
                pending: None,
                dead: Vec::new(),
                last_delivery: None,
                kind,
                wake_granted,
            };
            hook.challenge(shared, now)?;
            hook.cursor = partner_hook::ping_cursor(shared, place, caller).await?;
            partner_hook::declare(shared, place, id, Kind::Ping, caller).await?;
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Delivery,
                "starting ping registration at the checked space tail",
                space,
                seq = hook.cursor
            );
            hook.save(shared, place, None, true).await?;
            activate(shared, kept, id);
            return hook.revealed(shared);
        }
        PingHookAction::Inspect(id) | PingHookAction::Verify(id) | PingHookAction::Rotate(id) => id,
    };
    let bytes = shared
        .journals
        .primary
        .read_register(kept, key(id))
        .await?
        .ok_or_else(BrokerError::not_found)?;
    let mut hook: Hook = wire::decode(&bytes)?;
    let config = hook.registration.config();
    if config.registrant != caller.principal || config.space != space {
        return Err(BrokerError::not_found());
    }
    if matches!(action, PingHookAction::Inspect(_)) {
        let mut status = hook.status(shared)?;
        if authority(shared)
            .registration_removed(kept, id)
            .await?
            .is_some()
        {
            status.state = State::Removed;
            status.challenge = None;
        }
        return Ok(status);
    }
    live(shared, place, &hook, Ask::Standing).await?;
    let rotated = matches!(action, PingHookAction::Rotate(_));
    if rotated {
        // The replaced key keeps signing beside the new one until the sink has proven the origin
        // again and every ping that could be waiting under it is past its horizon.
        if hook.retired.len() + 1 >= rtk_webhooks::signing::MAX_SIGNATURE_ENTRIES {
            return Err(BrokerError::refused(Outcome::Overloaded));
        }
        let replaced = std::mem::replace(&mut hook.key, new_webhook_key());
        hook.retired.push((replaced, now));
        hook.generation = Generation(hook.generation.0 + 1);
        hook.registration.signing_key_rotated();
        hook.challenge(shared, now)?;
    } else if hook.registration.pending_challenge(now).is_some() {
        hook.registration
            .verify_challenge(
                network()?,
                shared.member_hooks.workers(),
                shared.clock.as_ref(),
            )
            .await
            .map_err(mapped)?;
    } else if hook.registration.challenge_due(now) {
        hook.challenge(shared, now)?;
    }
    live(shared, place, &hook, Ask::Standing).await?;
    hook.save(shared, place, Some(bytes), false).await?;
    activate(shared, kept, id);
    if rotated {
        hook.revealed(shared)
    } else {
        hook.status(shared)
    }
}

async fn indexed<P, J>(shared: &Arc<Shared<P, J>>, kept: SpaceId) -> BrokerResult<Index>
where
    P: PrimaryStore,
{
    Ok(shared
        .journals
        .primary
        .read_register(kept, index())
        .await?
        .as_deref()
        .map(wire::decode)
        .transpose()?
        .unwrap_or_default())
}

/// Like removal, cleanup requires membership and ownership even if the right to
/// register has lapsed. The index can still contain journaled removals.
pub(crate) async fn own_pings<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    place: Place,
) -> BrokerResult<wire::OwnPingsResult>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let authority = authority(shared);
    let mut registrations = Vec::new();
    for (id, (owner, until)) in indexed(shared, place.kept).await? {
        if owner == caller.principal
            && shared.now() < until
            && authority
                .registration_removed(place.kept, id)
                .await?
                .is_none()
        {
            registrations.push(id);
        }
    }
    Ok(wire::OwnPingsResult { registrations })
}

pub(crate) async fn recover<P, J>(shared: &Arc<Shared<P, J>>, kept: SpaceId) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    for (id, (_, until)) in indexed(shared, kept).await? {
        if shared.now() < until {
            activate(shared, kept, id);
        }
    }
    Ok(())
}

/// Start the one worker of a registration, unless it runs. A failing sink holds only its own.
fn activate<P, J>(shared: &Arc<Shared<P, J>>, kept: SpaceId, id: RegistrationId)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !shared.member_hooks.begin_ping(kept, id) {
        return;
    }
    let broker = shared.clone();
    shared.tracker.spawn(async move {
        let mut wait = ROUND;
        loop {
            let result = round(&broker, kept, id).await;
            // A partner that cannot be reached is asked less often, and so is a space that gives the
            // owner no right to it now: a role can give it back, and the pings go on by themselves.
            let away = |error: &BrokerError| {
                matches!(
                    error.outcome(),
                    Outcome::TargetUnavailable | Outcome::PolicyDenied
                )
            };
            wait = match result.as_ref().is_err_and(away) {
                true => (wait * 2).min(LONGEST_ROUND),
                false => ROUND,
            };
            match result {
                Ok(true) => {}
                Ok(false) => break,
                Err(error)
                    if error.outcome() == Outcome::NotFound
                        || broker.member_hooks.not_admitted(kept, &error.outcome()) =>
                {
                    note!(
                        Warn,
                        Step::Delivery,
                        "ping registration ends: no longer authorized",
                        space = kept,
                        registration = id,
                        outcome = error.outcome()
                    );
                    break;
                }
                Err(error) if error.outcome() == Outcome::PolicyDenied => {
                    note!(
                        Debug,
                        Step::Delivery,
                        "ping registration waits for its right",
                        space = kept,
                        outcome = Outcome::PolicyDenied
                    );
                }
                Err(error) => note!(
                    Warn,
                    Step::Delivery,
                    "ping round failed; tried again after the wait",
                    space = kept,
                    registration = id,
                    wait,
                    outcome = error.outcome()
                ),
            }
            tokio::select! {
                () = broker.cancel.cancelled() => break,
                () = tokio::time::sleep(wait) => {}
            }
        }
        broker.member_hooks.end_ping(kept, id);
    });
}

/// The last sequence number of `space`, looked for from `after` on.
pub(crate) async fn tail<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    after: Seq,
) -> BrokerResult<Seq>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut last = after;
    loop {
        let page = shared
            .journals
            .primary
            .read_space_from(space, Seq(last.0 + 1), PAGE)
            .await?;
        let Some(item) = page.last() else {
            return Ok(last);
        };
        last = item.seq;
    }
}

/// What a page of the log is, for a sink.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Activity {
    /// The kind of the last thing anyone said, if anyone said anything.
    said: Option<MessageKind>,
    /// Whether any of it is burn-classed.
    burns: bool,
    /// The highest wake granted for any of it.
    wake: WakeLevel,
    /// How far it goes.
    last: Seq,
}
/// Read a page of the log after `after`.
pub(crate) async fn activity<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    after: Seq,
    through: Option<Seq>,
) -> BrokerResult<Activity>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut activity = Activity {
        said: None,
        burns: false,
        wake: WakeLevel::None,
        last: after,
    };
    for item in shared
        .journals
        .primary
        .read_space_from(space, Seq(after.0 + 1), PAGE)
        .await?
    {
        if through.is_some_and(|through| item.seq > through) {
            break;
        }
        activity.last = item.seq;
        // A burned message has left the log, or is a tombstone that no longer decodes as one.
        let Ok(wire::LogRecord::Message(message)) = wire::LogRecord::decode(&item.ciphertext)
        else {
            continue;
        };
        let header = &message.header.statement;
        // Protocol traffic is not activity a person would be told of.
        if header.kind != MessageKind::Control {
            activity.said = Some(header.kind.clone());
            activity.burns |= !header.burn_class.triggers.is_none();
            let granted = message.grants.values().copied().max().unwrap_or_default();
            activity.wake = activity.wake.max(granted);
        }
    }
    Ok(activity)
}

/// What happened after what `hook` has told, as the space's sequencer has it.
async fn activity_of<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    hook: &Hook,
    through: Option<Seq>,
) -> BrokerResult<Activity>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let after = hook.cursor;
    if !place.is_abroad() {
        return activity(shared, place.space, after, through).await;
    }
    live(shared, place, hook, Ask::Activity { after, through })
        .await?
        .activity
        .ok_or(BrokerError::Failed("ping activity"))
}

async fn round<P, J>(
    shared: &Arc<Shared<P, J>>,
    kept: SpaceId,
    id: RegistrationId,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(bytes) = shared.journals.primary.read_register(kept, key(id)).await? else {
        return Ok(false);
    };
    let mut hook: Hook = wire::decode(&bytes)?;
    let place = Place {
        space: hook.registration.config().space,
        kept,
    };
    if partner_hook::ended(shared, kept, id, &hook.owner).await? {
        return Ok(false);
    }
    live(shared, place, &hook, Ask::Standing).await?;
    let now = shared.now();
    let mut changed = false;
    if hook.registration.challenge_due(now) && hook.registration.pending_challenge(now).is_none() {
        // The owner sees the new token when they look; deliveries go on until the proof lapses.
        hook.challenge(shared, now)?;
        changed = true;
    }
    if !hook.registration.rotation_pending() && !hook.retired.is_empty() {
        let pending = hook.pending.as_ref().map(|ping| ping.created);
        let before = hook.retired.len();
        hook.retired.retain(|(_, retired)| {
            now < retired.saturating_add(defaults::RETRY_HORIZON)
                || pending.is_some_and(|created| created < *retired)
        });
        changed |= hook.retired.len() != before;
    }
    match hook.registration.state(now) {
        State::Removed => return Ok(false),
        State::Verified => {}
        // Paused until the origin is proven. What is sequenced meanwhile is pinged about after.
        _ => {
            if changed {
                hook.save(shared, place, Some(bytes), false).await?;
            }
            return Ok(true);
        }
    }
    let mut stored = bytes;
    let recovered = hook.pending.is_some();
    if !recovered {
        let activity = activity_of(shared, place, &hook, None).await?;
        if activity.last == hook.cursor && !changed {
            return Ok(true);
        }
        if activity.said.is_some() {
            hook.pending = Some(ping(shared, &hook, &activity, now)?);
        } else {
            hook.cursor = activity.last;
        }
        // Stored before it is sent: a restart sends these bytes under this ID, or none.
        stored = hook.save(shared, place, Some(stored), false).await?;
    } else if changed {
        stored = hook.save(shared, place, Some(stored), false).await?;
    }
    let Some(pending) = hook.pending.as_ref().filter(|ping| ping.due <= now) else {
        return Ok(true);
    };
    let (through, created, failures) = (pending.through, pending.created, pending.failures);
    let event = FrozenEvent::restore(&pending.event, pending.digest).map_err(mapped)?;
    let scope = Scope::Space(kept);
    let previous = shared
        .journals
        .primary
        .state(rtk_store::JournalKind::Evidence, scope, report_key(id))
        .await?
        .as_deref()
        .map(wire::decode::<Evidence>)
        .transpose()?;
    if let Some(prior) = &previous
        && prior.status == Status::Delivered
        && prior.through >= through
    {
        // Recover the receipt even if the activity has since burned.
        hook.delivered(prior, shared.broker_id(), shared.keys.signing())?;
        hook.save(shared, place, Some(stored), false).await?;
        return Ok(true);
    }
    // §8.5. The worker can stop after the first POST before saving its failure.
    // Check the frozen range on every recovery, even with zero saved failures.
    if recovered
        && activity_of(shared, place, &hook, Some(through))
            .await?
            .said
            .is_none()
    {
        note!(
            Info,
            Step::Delivery,
            "pending ping dropped: what it was about has burned",
            space = kept,
            registration = id,
            through
        );
        hook.cursor = through;
        hook.pending = None;
        hook.save(shared, place, Some(stored), false).await?;
        return Ok(true);
    }
    let duplicates = previous
        .filter(|prior| &prior.event == event.id())
        .map_or(u64::from(failures), |prior| {
            prior.possible_duplicates.saturating_add(1)
        });
    if now >= created.saturating_add(defaults::RETRY_HORIZON) {
        note!(
            Error,
            Step::Delivery,
            "ping abandoned: it was not delivered within the retry horizon",
            space = kept,
            registration = id,
            created,
            attempts = failures
        );
        hook.dead_letter(id, &event, now, duplicates.saturating_sub(1), through);
        hook.save(shared, place, Some(stored), false).await?;
        return Ok(true);
    }
    // A recovered pending ping may be the first write since startup. Acquire
    // through the space actor, just like the initial freeze.
    if shared.leases.held(scope).is_none() {
        stored = hook.save(shared, place, Some(stored), false).await?;
    }
    let lease = shared
        .leases
        .held(scope)
        .ok_or_else(|| BrokerError::refused(Outcome::Fenced))?;
    let effect =
        rtk_types::EffectId::from_bytes(rtk_crypto::sha256(event.id().as_str().as_bytes()));
    let mut evidence = Evidence {
        space: kept,
        registration: id,
        event: event.id().clone(),
        through,
        generation: lease.generation,
        commitment: rtk_crypto::args_commitment(
            &shared.keys.ping_effect_key()?,
            "webhook.ping",
            &(event.id(), event.digest()),
            &hook.registration.config().sink_url,
            &effect,
        )?,
        possible_duplicates: duplicates,
        at: shared.now(),
        status: Status::Started,
        executor: shared.keys.verifying_key(),
    };
    let sign = async |record: Evidence| {
        let key = shared.keys.signing().clone();
        let signed = shared
            .journals
            .compute()
            .submit(move || rtk_proto::Signed::sign(record, &key))?
            .await??;
        Ok::<_, BrokerError>(signed)
    };
    shared
        .journals
        .commit_ping(lease, sign(evidence.clone()).await?, Some(stored.clone()))
        .await?;
    let status = send(shared, place, &hook, &event).await;
    rtk_env::failpoint!("broker.after_ping_send")
        .map_err(|_| BrokerError::refused(Outcome::OutcomeUnknown { reason: None }))?;
    let now = shared.now();
    let delivered = status
        .as_ref()
        .is_ok_and(|status| (200..300).contains(status));
    evidence.at = now;
    evidence.status = if delivered {
        Status::Delivered
    } else {
        Status::Unknown
    };
    shared
        .journals
        .commit_ping(lease, sign(evidence.clone()).await?, None)
        .await?;
    let Some(pending) = hook.pending.as_mut() else {
        return Ok(true);
    };
    if delivered {
        note!(
            Info,
            Step::Delivery,
            "ping delivered",
            space = kept,
            registration = id,
            through,
            possible_duplicates = duplicates
        );
        hook.delivered(&evidence, shared.broker_id(), shared.keys.signing())?;
    } else {
        pending.failures = pending.failures.saturating_add(1);
        match rtk_delivery::retry_after(
            hook.registration.retry_policy(),
            pending.failures,
            now,
            pending.created,
            &mut OsRng,
        )
        .map_err(|error| BrokerError::from_outcome(&error))?
        {
            rtk_delivery::RetryDecision::RetryAt(at) => {
                note!(
                    Warn,
                    Step::Delivery,
                    "ping not delivered; sent again when due",
                    space = kept,
                    registration = id,
                    through,
                    attempt = pending.failures,
                    status = status.as_ref().ok().copied().unwrap_or_default(),
                    due = at
                );
                pending.due = at;
            }
            _ => {
                note!(
                    Error,
                    Step::Delivery,
                    "ping abandoned: no attempts left",
                    space = kept,
                    registration = id,
                    through,
                    attempts = pending.failures
                );
                hook.dead_letter(id, &event, now, duplicates, through);
            }
        }
    }
    hook.save(shared, place, Some(stored), false).await?;
    Ok(true)
}

/// A new ping for `activity`.
fn ping<P, J>(
    shared: &Arc<Shared<P, J>>,
    hook: &Hook,
    activity: &Activity,
    now: Timestamp,
) -> BrokerResult<Ping> {
    let last = activity.last;
    let config = hook.registration.config();
    let digest = rtk_crypto::sha256(&wire::encode(&(
        "ratatoskr.ping",
        config.id,
        hook.cursor,
        last,
    ))?);
    let event = FrozenEvent::ping(
        EventId::new(data_encoding::HEXLOWER.encode(&digest)).map_err(mapped)?,
        &format!(
            "ratatoskr:broker/{}",
            data_encoding::HEXLOWER.encode(&shared.keys.broker_id().0)
        ),
        now,
        PingData {
            subscription: config.id.to_string(),
            space: config.space_handle.clone(),
            cursor: Some(last.0),
            kind: activity
                .said
                .as_ref()
                .filter(|_| hook.kind)
                .map(ToString::to_string),
            wake_granted: hook.wake_granted.then_some(activity.wake),
        },
        activity.burns,
    )
    .map_err(mapped)?;
    Ok(Ping {
        event: event.snapshot().map_err(mapped)?.to_vec(),
        digest: event.digest(),
        created: now,
        through: last,
        failures: 0,
        due: now,
    })
}

async fn send<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    hook: &Hook,
    event: &FrozenEvent,
) -> BrokerResult<u16>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let service = &shared.member_hooks;
    let config = hook.registration.config();
    let permit = service
        .workers()
        .acquire_sink(config, shared.now())
        .map_err(mapped)?;
    let signers = std::iter::once(hook.key)
        .chain(hook.retired.iter().map(|(key, _)| *key))
        .map(|key| hook.signer(shared, key))
        .collect::<BrokerResult<Vec<_>>>()?;
    let progress = rtk_net::SendProgress::default();
    let result = rtk_webhooks::send::Sender {
        network: service.network(shared.clock.clone())?,
        compute: shared.journals.compute(),
        clock: shared.clock.as_ref(),
        mac: &shared.keys.webhook_macs(config.id),
    }
    .post(
        &hook.registration,
        event,
        &signers.iter().collect::<Vec<_>>(),
        &progress,
        async {
            live(shared, place, hook, Ask::Standing)
                .await
                .map(drop)
                .map_err(|error| rtk_webhooks::Error::new(error.outcome(), "ping authority"))
        },
    )
    .await;
    permit.complete(
        result
            .as_ref()
            .is_ok_and(|status| (200..300).contains(status)),
        shared.now(),
    );
    result.map_err(mapped)
}
