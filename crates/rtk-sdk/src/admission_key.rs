//! Admission HPKE keys (§13.9): only current invite/admit holders receive the private key.
//! The card/handle and admission-airlock service consumes these typed SDK artifacts.
use crate::endpoint::Ctx;
use crate::{Endpoint, OutboxId, Result, SdkError};
use rtk_crypto::{HpkeEnvelope, KeyClass, StatementClass, X25519Public, X25519Secret};
use rtk_env::log::{self, note};
use rtk_proto::{ControlPayload, Payload, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, Generation, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;
const RECEIVER: &str = "admission-receiver";
const KEY: &str = "admission-shared-key";
pub(crate) const RECEIVER_CONTROL: &str = "rtk-sdk.admission-receiver";
pub(crate) const KEY_CONTROL: &str = "rtk-sdk.admission-key";
/// The public key that a holder's device was removed under. The broker takes no request sealed to it
/// from then on, whether or not that device ever got the key.
const LEFT: &str = "admission-key-left";
/// When this device's receiving key was sequenced.
const ASKED: &str = "admission-receiver-asked";
/// How long a holder without the key waits for one that has it before it makes a new one: whoever
/// has it is not to be reached then.
const UNANSWERED: DurationMs = DurationMs::from_hours(1);
/// The requests that wait, for a holder that could not read them when they came.
pub(crate) const REQUESTS_CONTROL: &str = "rtk-sdk.admission-requests";
/// The most requests one such control carries: each has a note of up to 4 KiB and a card.
const HANDED_ON: usize = 8;
/// The admission-key control this endpoint queued last for a space and has yet to see sequenced.
const MAINTENANCE: &str = "admission-key-maintenance";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionReceiver {
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub public: X25519Public,
}
impl Statement for AdmissionReceiver {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.admission-receiver", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionPublicKey {
    pub space: SpaceId,
    pub generation: Generation,
    pub public: X25519Public,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Distribution {
    public: AdmissionPublicKey,
    holders: [u8; 32],
    issuer: DeviceId,
    /// By each holder's place in the space ([`crate::chain::slot`]), here and in `receivers`: two
    /// people may have devices of one number.
    shares: BTreeMap<DeviceId, HpkeEnvelope>,
    /// The receiving keys it was sealed to, for a holder that came after they were published and
    /// has to make the next one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    receivers: BTreeMap<DeviceId, Signed<AdmissionReceiver>>,
}
/// Requests to join, sealed again to the key they follow.
#[derive(Serialize, Deserialize)]
struct Handover {
    requests: Vec<crate::join::SealedJoinRequest>,
    /// Whether that is all that waits, as far as whoever made the key knows.
    complete: bool,
}
impl Statement for Distribution {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.admission-key", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequestData {
    pub space: SpaceId,
    pub requester: PrincipalId,
    pub device: DeviceId,
    pub key_package: rtk_proto::KeyPackageRef,
    pub client_class: rtk_types::ClientClass,
    pub note: String,
    pub expires: Timestamp,
    /// Where the requester's device would send what it reads there, as it declares (§7.5): its
    /// approver sees a gateway or another plaintext service before letting it in.
    pub egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
    /// Who the requester is, for an approver that never met it.
    pub card: Option<crate::IdentityCard>,
}
impl Statement for JoinRequestData {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.join-request", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedJoinRequest {
    pub key: AdmissionPublicKey,
    pub requester: PrincipalId,
    pub device: DeviceId,
    pub envelope: HpkeEnvelope,
}
fn receiver_key(space: SpaceId, place: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), place.as_bytes().as_slice()].concat()
}
/// Whether this device's receiving key was sequenced.
fn own_receiver(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let place = crate::chain::own_slot(ctx, space)?;
    ctx.tx.exists(RECEIVER, &receiver_key(space, place))
}
fn key_name(space: SpaceId) -> String {
    format!("rtk-sdk.admission-receiver.{space}")
}
fn holds(ctx: &Ctx<'_>, record: &crate::space::SpaceRecord, principal: PrincipalId) -> bool {
    ["admit", "invite"]
        .iter()
        .any(|right| record.policy.holds_at(principal, right, ctx.now))
}
/// By place.
fn holders(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<BTreeMap<DeviceId, PrincipalId>> {
    let record = crate::space::load(ctx.tx, space)?;
    crate::space::roster(ctx, space)?
        .into_iter()
        .filter(|m| holds(ctx, &record, m.principal))
        .map(|m| Ok((crate::chain::slot_of(ctx.tx, space, &m)?, m.principal)))
        .collect()
}
fn holder_digest(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.sdk.admission-holders",
        &holders(ctx, space)?,
    )?)
}
/// Whether nobody but a current holder has the key of `distribution`.
fn only_holders(ctx: &mut Ctx<'_>, space: SpaceId, distribution: &Distribution) -> Result<bool> {
    let holders = holders(ctx, space)?;
    Ok(distribution
        .shares
        .keys()
        .all(|device| holders.contains_key(device)))
}
/// `principal`'s device was removed from the space. Asks what the broker asks, so that both take the
/// key for withdrawn, or neither.
pub(crate) fn left(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    principal: PrincipalId,
) -> Result<()> {
    let space = record.space;
    let Some(shared) = ctx.tx.get::<Signed<Distribution>>(KEY, space.as_bytes())? else {
        return Ok(());
    };
    let broker = ctx
        .tx
        .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, space.as_bytes())?;
    let held = broker.is_some_and(|policy| {
        let rights = policy.rights_of(principal);
        ["admit", "invite"]
            .iter()
            .any(|right| rtk_broker::policy::holds(&rights, right))
    });
    if held || holds(ctx, record, principal) {
        ctx.tx
            .put(LEFT, space.as_bytes(), &shared.statement.public.public)?;
    }
    Ok(())
}
/// The places a new key goes to: the holders whose receiving key this device knows. The others
/// get theirs once they were online. `None` where that would leave out a holder that has the key,
/// or may have it because it was here before this device, and that can still be waited for.
fn recipients(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
) -> Result<Option<BTreeSet<DeviceId>>> {
    let space = record.space;
    let mut waiting: BTreeSet<_> = holders(ctx, space)?.into_keys().collect();
    let mut known = BTreeSet::new();
    for device in &waiting {
        if ctx.tx.exists(RECEIVER, &receiver_key(space, *device))? {
            known.insert(*device);
        }
    }
    waiting.retain(|device| !known.contains(device));
    let shared: Option<Signed<Distribution>> = ctx.tx.get(KEY, space.as_bytes())?;
    let complete = match shared {
        Some(old) => waiting
            .iter()
            .all(|device| !old.statement.shares.contains_key(device)),
        // Its creator was there before anybody published a receiving key.
        None => waiting.is_empty() || record.policy.creator == ctx.principal()?,
    };
    let unanswered = ctx
        .tx
        .get::<Timestamp>(ASKED, space.as_bytes())?
        .is_some_and(|asked| ctx.now.saturating_since(asked) >= UNANSWERED);
    Ok(((complete || unanswered) && !known.is_empty()).then_some(known))
}
/// The places that have the key this device last heard of, and whether it is one of them.
pub(crate) fn readers(ctx: &Ctx<'_>, space: SpaceId) -> Result<(BTreeSet<DeviceId>, bool)> {
    let shared: Option<Signed<Distribution>> = ctx.tx.get(KEY, space.as_bytes())?;
    let have: BTreeSet<_> = shared
        .map(|shared| shared.statement.shares.into_keys().collect())
        .unwrap_or_default();
    let mine = have.contains(&crate::chain::own_slot(ctx, space)?);
    Ok((have, mine))
}
/// Queue the undecided requests this device can read for `to`, which could not read them when they
/// came and have the key `public` now (§13.9). With `all`, `to` also learns whether nothing else
/// waits.
fn hand_on(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    public: &AdmissionPublicKey,
    to: &BTreeSet<DeviceId>,
    all: bool,
) -> Result<()> {
    let to: BTreeSet<PrincipalId> = holders(ctx, record.space)?
        .into_iter()
        .filter(|(device, _)| to.contains(device))
        .map(|(_, principal)| principal)
        .collect();
    let mut complete = all && !crate::join::unread_in(ctx, record.space)?;
    let mut requests = Vec::new();
    for asked in crate::join::undecided(ctx, record.space)? {
        let Some(signed) = asked.signed else {
            complete = false;
            continue;
        };
        let aad = rtk_codec::to_vec(&(public.clone(), asked.requester, asked.device))?;
        let envelope = rtk_crypto::hpke_seal(
            &public.public,
            b"ratatoskr.join-request",
            &aad,
            &rtk_codec::to_vec(&signed)?,
        )?;
        requests.push(crate::join::SealedJoinRequest {
            request: asked.request,
            sealed: EncryptedJoinRequest {
                key: public.clone(),
                requester: asked.requester,
                device: asked.device,
                envelope,
            },
            intent: asked.intent,
        });
    }
    if to.is_empty() || (requests.is_empty() && !complete) {
        return Ok(());
    }
    // The first one says whether that is all, also where nothing waits.
    loop {
        let rest = requests.split_off(requests.len().min(HANDED_ON));
        let mut compose = crate::Compose::new(
            record.space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: REQUESTS_CONTROL.into(),
                body: rtk_codec::to_vec(&Handover { requests, complete })?,
            }),
        );
        compose.audience = rtk_proto::Audience::Principals(to.clone());
        crate::outbox::queue(ctx, compose)?;
        if rest.is_empty() {
            return Ok(());
        }
        requests = rest;
        complete = false;
    }
}
/// Take the requests a holder hands on with a new key. Everybody else in the space leaves them.
pub(crate) fn receive_requests(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    let handover: Handover = rtk_codec::from_slice(bytes)?;
    if handover.requests.len() > HANDED_ON {
        return Err(Outcome::Malformed.into());
    }
    if !holds(ctx, &record, sender) {
        return Err(Outcome::PolicyDenied.into());
    }
    if !holds(ctx, &record, ctx.principal()?) || !readers(ctx, space)?.1 {
        return Ok(());
    }
    if handover.complete {
        crate::join::forget_unread(ctx, space, None)?;
    }
    for asked in handover.requests {
        if asked.sealed.key.space != space || asked.is_own(ctx)? {
            continue;
        }
        let stored = crate::join::open_and_store_join_request(ctx, asked);
        if let Err(outcome) = crate::receive::verdict(stored)? {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Admission,
                "a join request that was handed on does not count here",
                space,
                outcome
            );
        }
    }
    Ok(())
}
pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    if !holds(ctx, &record, sender) {
        return Err(Outcome::PolicyDenied.into());
    }
    if name == RECEIVER_CONTROL {
        let receiver: Signed<AdmissionReceiver> = rtk_codec::from_slice(bytes)?;
        let r = &receiver.statement;
        if r.space != space || r.principal != sender {
            return Err(Outcome::PolicyDenied.into());
        }
        crate::facts::sent(ctx, sender, r.device, &receiver)?;
        // A receiver key is stable for the device's membership. A replacement must use a
        // new device identity; no stale control can change where a future secret is sealed.
        let place = crate::chain::slot(ctx.tx, space, sender, r.device)?;
        let key = receiver_key(space, place);
        if let Some(old) = ctx.tx.get::<Signed<AdmissionReceiver>>(RECEIVER, &key)? {
            old.verify(&crate::evidence::historical_signer(
                ctx,
                old.statement.device,
                &old,
            )?)
            .map_err(|_| crate::store::corrupt("admission receiver"))?;
            if old.statement != receiver.statement {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        if place == crate::chain::own_slot(ctx, space)?
            && !ctx.tx.exists(ASKED, space.as_bytes())?
        {
            ctx.tx.put(ASKED, space.as_bytes(), &ctx.now)?;
        }
        return ctx.tx.put(RECEIVER, &key, &receiver);
    }
    let distribution: Signed<Distribution> = rtk_codec::from_slice(bytes)?;
    let d = &distribution.statement;
    crate::facts::sent(ctx, sender, d.issuer, &distribution)?;
    let issuer = crate::chain::slot(ctx.tx, space, sender, d.issuer)?;
    let own = crate::chain::own_slot(ctx, space)?;
    if d.public.space != space
        || d.holders != holder_digest(ctx, space)?
        || d.shares.len() > 64
        || !d.shares.contains_key(&issuer)
        || !only_holders(ctx, space, d)?
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let old: Option<Signed<Distribution>> = ctx.tx.get(KEY, space.as_bytes())?;
    if let Some(old) = &old {
        old.verify(
            &crate::receive::verdict(crate::evidence::historical_signer(
                ctx,
                old.statement.issuer,
                old,
            ))?
            .map_err(|_| crate::store::corrupt("admission key signer"))?,
        )
        .map_err(|_| crate::store::corrupt("admission key"))?;
    }
    if old.as_ref().is_some_and(|old| {
        old.statement.public.generation >= d.public.generation && old != &distribution
    }) {
        return Err(Outcome::PolicyInputStale.into());
    }
    let owners = holders(ctx, space)?;
    for (place, receiver) in &d.receivers {
        let key = receiver_key(space, *place);
        let named = &receiver.statement;
        if owners.get(place) != Some(&named.principal)
            || named.space != space
            || crate::chain::slot(ctx.tx, space, named.principal, named.device)? != *place
            || ctx.tx.exists(RECEIVER, &key)?
        {
            continue;
        }
        let checked = crate::facts::sent(ctx, named.principal, named.device, receiver).map(drop);
        if crate::receive::verdict(checked)?.is_ok() {
            ctx.tx.put(RECEIVER, &key, receiver)?;
        }
    }
    let mut secret = None;
    if let Some(envelope) = d.shares.get(&own) {
        // A peer can address a share to any holder, including one that never published a
        // receiver. Only our recorded publication makes a missing private key a local fault.
        let receiver = match ctx.inner.keystore.agreement_key(&key_name(space))? {
            Some(receiver) => receiver,
            None if own_receiver(ctx, space)? => {
                return Err(crate::store::missing("admission receiver key"));
            }
            None => return Err(Outcome::PolicyInputStale.into()),
        };
        let seed = rtk_crypto::hpke_open(
            &receiver,
            b"ratatoskr.admission-key",
            &rtk_codec::to_vec(&d.public)?,
            envelope,
        )?;
        let array = Zeroizing::new(
            seed.as_slice()
                .try_into()
                .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
        );
        if crate::keys::agreement_from_seed(&array).public_key() != d.public.public {
            return Err(Outcome::DecryptFailed.into());
        }
        secret = Some(seed);
    }
    ctx.tx.put_with_secret(
        KEY,
        space.as_bytes(),
        &distribution,
        secret.as_deref().map(|s| s.as_slice()),
    )?;
    // Somebody without the last key made this one, and cannot hand on what came under that. One of
    // those who had it does.
    let before = old.map(|old| old.statement.shares).unwrap_or_default();
    let first = before.keys().find(|device| d.shares.contains_key(device));
    if !before.contains_key(&issuer) && first == Some(&own) {
        let mut to: BTreeSet<_> = d.shares.keys().copied().collect();
        to.retain(|device| !before.contains_key(device));
        let handed = hand_on(ctx, &record, &d.public, &to, false);
        // The key counts all the same.
        crate::receive::verdict(handed)?.ok();
    }
    Ok(())
}
fn current(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<AdmissionPublicKey> {
    if let Some(key) = current_key(ctx, space)? {
        return Ok(key);
    }
    ctx.tx.clear_secret(KEY, space.as_bytes())?;
    Err(Outcome::PolicyInputStale.into())
}
/// Queue this device's receiving key for a space it holds `admit` or `invite` in.
fn publish_receiver(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<OutboxId> {
    crate::facts::require_fresh_in(ctx, space)?;
    let record = crate::space::load(ctx.tx, space)?;
    if !holds(ctx, &record, ctx.principal()?) {
        return Err(Outcome::PolicyDenied.into());
    }
    let name = key_name(space);
    let key = match ctx.inner.keystore.agreement_key(&name)? {
        Some(k) => k,
        None => {
            let k = X25519Secret::generate(ctx.rng);
            ctx.inner.keystore.put_agreement_key(&name, &k)?;
            k
        }
    };
    let signed = Signed::sign(
        AdmissionReceiver {
            space,
            principal: ctx.principal()?,
            device: ctx.inner.device,
            public: key.public_key(),
        },
        ctx.inner.keys().signing(),
    )?;
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: RECEIVER_CONTROL.into(),
                body: rtk_codec::to_vec(&signed)?,
            }),
        ),
    )
}

/// Queue a new admission key shared with the current holders' devices ([`recipients`]).
fn rotate(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<OutboxId> {
    crate::facts::require_fresh_in(ctx, space)?;
    let record = crate::space::load(ctx.tx, space)?;
    if !holds(ctx, &record, ctx.principal()?) {
        return Err(Outcome::PolicyDenied.into());
    }
    let owners = recipients(ctx, &record)?.ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    if owners.len() > 64 {
        return Err(Outcome::Overloaded.into());
    }
    let old: Option<Signed<Distribution>> = ctx.tx.get(KEY, space.as_bytes())?;
    if let Some(old) = &old {
        old.verify(
            &crate::receive::verdict(crate::evidence::historical_signer(
                ctx,
                old.statement.issuer,
                old,
            ))?
            .map_err(|_| crate::store::corrupt("admission key signer"))?,
        )
        .map_err(|_| crate::store::corrupt("admission key"))?;
    }
    let had = readers(ctx, space)?;
    let generation = Generation(match &old {
        Some(old) => (old.statement.public.generation.0)
            .checked_add(1)
            .ok_or(SdkError::Outcome(Outcome::Malformed))?,
        None if record.policy.creator == ctx.principal()? => 1,
        // There may have been keys before this device came, each made at a lower position.
        None => record.cursor.0.saturating_add(1),
    });
    let seed = Zeroizing::new(ctx.random());
    let key = crate::keys::agreement_from_seed(&seed);
    let public = AdmissionPublicKey {
        space,
        generation,
        public: key.public_key(),
    };
    let aad = rtk_codec::to_vec(&public)?;
    let mut shares = BTreeMap::new();
    let mut receivers = BTreeMap::new();
    for place in &owners {
        let receiver: Signed<AdmissionReceiver> = ctx
            .tx
            .get(RECEIVER, &receiver_key(space, *place))?
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
        receiver
            .verify(
                &crate::receive::verdict(crate::evidence::historical_signer(
                    ctx,
                    receiver.statement.device,
                    &receiver,
                ))?
                .map_err(|_| crate::store::corrupt("admission receiver signer"))?,
            )
            .map_err(|_| crate::store::corrupt("admission receiver"))?;
        shares.insert(
            *place,
            rtk_crypto::hpke_seal(
                &receiver.statement.public,
                b"ratatoskr.admission-key",
                &aad,
                seed.as_slice(),
            )?,
        );
        receivers.insert(*place, receiver);
    }
    let signed = Signed::sign(
        Distribution {
            public,
            holders: holder_digest(ctx, space)?,
            issuer: ctx.inner.device,
            shares,
            receivers,
        },
        ctx.inner.keys().signing(),
    )?;
    let id = crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: KEY_CONTROL.into(),
                body: rtk_codec::to_vec(&signed)?,
            }),
        ),
    )?;
    // Whoever had no key could not read what came under the last one. Where this device had none
    // itself, its requests are older, and nobody else may have them.
    let (before, mine) = had;
    let mut to = owners;
    to.remove(&crate::chain::own_slot(ctx, space)?);
    if mine {
        to.retain(|device| !before.contains(device));
    }
    hand_on(ctx, &record, &signed.statement.public, &to, mine)?;
    Ok(id)
}

/// The current public admission key, without clearing anything: `None` once a holder left or lost
/// the right (§13.9: the service then fails closed). A new holder that has yet to get
/// it closes nothing: it may be away for weeks.
pub(crate) fn current_key(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<AdmissionPublicKey>> {
    let Some(value) = ctx.tx.get::<Signed<Distribution>>(KEY, space.as_bytes())? else {
        return Ok(None);
    };
    value
        .verify(
            &crate::receive::verdict(crate::evidence::historical_signer(
                ctx,
                value.statement.issuer,
                &value,
            ))?
            .map_err(|_| crate::store::corrupt("admission key signer"))?,
        )
        .map_err(|_| crate::store::corrupt("admission key"))?;
    let left = ctx.tx.get::<X25519Public>(LEFT, space.as_bytes())?;
    let stands =
        left != Some(value.statement.public.public) && only_holders(ctx, space, &value.statement)?;
    Ok(stands.then_some(value.statement.public))
}

/// The next admission-key step for one space (§13.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Nothing to do, or waiting for another holder.
    Idle,
    /// Nothing but the card, which waits for the broker's notice of what it holds of the space.
    Unheard,
    /// Wait until this endpoint applied the control it queued for the step before.
    Applied(OutboxId),
    /// Publish this device's receiving key.
    Receiver,
    /// Share a new key with the current holders' devices.
    Rotate,
    /// Bring the broker's card in line with the current key (or withdraw it while none is).
    Card,
}

fn step(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Step> {
    let record = crate::space::load(ctx.tx, space)?;
    if record.state != crate::SpaceState::Active {
        return Ok(Step::Idle);
    }
    let me = ctx.principal()?;
    let visibility = record.policy.policy.discoverability;
    // Only the card depends on it. Who joined after the last notice hears none until the broker's
    // policy changes again, and the others wait for that device's receiving key meanwhile.
    let broker = ctx
        .tx
        .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, space.as_bytes())?;
    let nothing = match broker {
        Some(_) => Step::Idle,
        None => Step::Unheard,
    };
    let published = broker.filter(|broker| crate::join::may_publish(broker, visibility, me));
    if visibility == rtk_types::Discoverability::Private {
        return Ok(match published {
            Some(broker) if broker.card.is_some() => Step::Card,
            _ => nothing,
        });
    }
    let holder = holds(ctx, &record, me);
    if !holder && published.is_none() {
        return Ok(nothing);
    }
    // One control at a time: the next step is decided on the state that control produces, once
    // this endpoint has applied it.
    if let Some(id) = ctx.tx.get::<OutboxId>(MAINTENANCE, space.as_bytes())?
        && crate::outbox::load(ctx.tx, id)?.is_some_and(|entry| match entry.state {
            crate::outbox::EntryState::Queued | crate::outbox::EntryState::Prepared { .. } => true,
            crate::outbox::EntryState::Accepted { seq, .. } => record.cursor < seq,
            crate::outbox::EntryState::Failed(_) => false,
        })
    {
        return Ok(Step::Applied(id));
    }
    let current = current_key(ctx, space)?;
    if let Some(key) = &current {
        if let Some(broker) = &published
            && (broker.visibility != visibility
                || match &broker.card {
                    Some(card) => !crate::join::card_current(ctx, card, &record, key)?,
                    None => true,
                })
        {
            return Ok(Step::Card);
        }
    } else if published.is_some_and(|broker| broker.card.is_some())
        && ctx.tx.exists(KEY, space.as_bytes())?
    {
        // Withdraw the old key even if this publisher lost the last admission right. One that
        // joined after the key was shared has not read it, and cannot tell that it is old.
        return Ok(Step::Card);
    }
    if !holder {
        return Ok(nothing);
    }
    if !own_receiver(ctx, space)? {
        return Ok(Step::Receiver);
    }
    let have: Option<BTreeSet<_>> = match current {
        Some(_) => ctx
            .tx
            .get::<Signed<Distribution>>(KEY, space.as_bytes())?
            .map(|shared| shared.statement.shares.into_keys().collect()),
        None => None,
    };
    Ok(match recipients(ctx, &record)? {
        Some(next) if have.as_ref() != Some(&next) => Step::Rotate,
        None if have.is_none() => Step::Idle,
        _ => nothing,
    })
}

impl Endpoint {
    /// Keep every space's admission key in step with the `admit`/`invite` holders (§13.9): this
    /// device publishes its receiving key when it becomes a holder of a Listed or Unlisted space,
    /// a holder shares a new key whenever one leaves (who gets nothing new) or another can get it,
    /// and a holder of `list` withdraws the card while somebody has its key who is no holder, and
    /// republishes it with the new one. One space's
    /// fault never stops the others; the first fault is returned after the pass.
    pub async fn maintain_admission_keys(&self, client: &crate::BrokerClient) -> Result<()> {
        let mut failure = None;
        for space in self.spaces().await? {
            if let Err(error) = self.maintain_admission_key(client, space).await {
                note!(
                    Warn,
                    log::Step::Admission,
                    "admission key maintenance of a space deferred to the next pass",
                    space,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Take the next step for `space`, and return which it was. One caller at a time: whoever needs
    /// the key now and the periodic upkeep would otherwise each make their own.
    pub(crate) async fn maintain_admission_key(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
    ) -> Result<Step> {
        let turn = crate::endpoint::shared_lock(&self.inner.admission_locks, space);
        let _turn = turn.lock().await;
        let next = self.run(move |ctx| step(ctx, space)).await?;
        match next {
            Step::Idle | Step::Unheard | Step::Applied(_) => {}
            Step::Card => self.publish_managed_policy(client, space).await?,
            step => {
                self.run_changed(move |ctx| {
                    // Decided again inside the writing transaction.
                    if self::step(ctx, space)? != step {
                        return Ok(());
                    }
                    let id = match step {
                        Step::Receiver => publish_receiver(ctx, space)?,
                        _ => rotate(ctx, space)?,
                    };
                    ctx.tx.put(MAINTENANCE, space.as_bytes(), &id)
                })
                .await?;
                client.flush();
            }
        }
        Ok(next)
    }

    /// A newly admitted holder publishes this once before another holder can rotate to it.
    pub async fn publish_admission_receiver(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| publish_receiver(ctx, space))
            .await
    }
    /// Rotation is sequenced. The key of a holder that left is unavailable at once, and the service
    /// fails closed until the next one is shared.
    pub async fn rotate_admission_key(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| rotate(ctx, space)).await
    }
    /// This is the only portion a card or L0 page publishes; it contains no roster.
    pub async fn admission_public_key(&self, space: SpaceId) -> Result<AdmissionPublicKey> {
        self.run_changed(move |ctx| match current(ctx, space) {
            Ok(key) => Ok(Ok(key)),
            Err(error) => Ok(Err(error)),
        })
        .await?
    }
    pub async fn seal_join_request(
        &self,
        key: AdmissionPublicKey,
        key_package: rtk_proto::KeyPackageRef,
        note: String,
    ) -> Result<EncryptedJoinRequest> {
        if note.len() > 4096 {
            return Err(Outcome::Malformed.into());
        }
        self.run(move |ctx| {
            let expires = request_expiry(ctx)?;
            seal_join_request_ctx(ctx, key, key_package, note, expires)
        })
        .await
    }
    /// Verified data for the admission airlock. This API never queues a model instruction,
    /// creates membership or replaces the requester's subsequent join-consent ceremony.
    pub async fn open_join_request(
        &self,
        request: EncryptedJoinRequest,
    ) -> Result<JoinRequestData> {
        self.run_changed(move |ctx| {
            Ok(open_join_request_ctx(ctx, request)
                .map(|signed| signed.statement)
                .map_err(|_| SdkError::Outcome(Outcome::NotAdmitted)))
        })
        .await?
    }
}

/// Open an admission-sealed join request inside an existing endpoint transaction. The broker
/// carries only the encrypted artifact; the approver endpoint is the only place that can inspect
/// the note, client class and KeyPackage reference.
pub(crate) fn open_join_request_ctx(
    ctx: &mut Ctx<'_>,
    request: EncryptedJoinRequest,
) -> Result<Signed<JoinRequestData>> {
    crate::facts::require_fresh_in(ctx, request.key.space)?;
    let record = crate::space::load(ctx.tx, request.key.space)?;
    if !holds(ctx, &record, ctx.principal()?) {
        return Err(Outcome::NotAdmitted.into());
    }
    // A requester names the key by the card it read it from; the key itself decides.
    if current(ctx, request.key.space)?.public != request.key.public {
        return Err(Outcome::NotAdmitted.into());
    }
    let seed = ctx
        .tx
        .get_secret(KEY, request.key.space.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let seed = Zeroizing::new(crate::store::exact(&seed, "admission key seed")?);
    let key = crate::keys::agreement_from_seed(&seed);
    let bytes = rtk_crypto::hpke_open(
        &key,
        b"ratatoskr.join-request",
        &rtk_codec::to_vec(&(request.key.clone(), request.requester, request.device))?,
        &request.envelope,
    )?;
    let value: Signed<JoinRequestData> = rtk_codec::from_slice(&bytes)?;
    if let Some(card) = value.statement.card.clone()
        && card.principal() == request.requester
    {
        card.take(ctx)?;
    }
    // Neither the request nor anything before it introduced this device: it may be known later.
    if crate::facts::load(ctx.tx, request.requester)?
        .is_none_or(|facts| facts.entry(request.device).is_none())
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    value.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        request.requester,
        request.device,
    )?)?;
    let data = &value.statement;
    if let Some(declared) = &data.egress {
        let named = &declared.statement;
        if (named.member, named.device, named.space) != (data.requester, data.device, data.space)
            || named.destinations.len() > 256
        {
            return Err(Outcome::NotAdmitted.into());
        }
        declared.verify(&crate::facts::device_key(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            data.requester,
            data.device,
        )?)?;
    }
    if data.space != request.key.space
        || data.requester != request.requester
        || data.device != request.device
        || data.note.len() > 4096
        || data.expires <= ctx.now
        || data.expires > request_expiry(ctx)?
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(value)
}

/// The local window sets both the requested lifetime and the longest one we accept.
pub(crate) fn request_expiry(ctx: &Ctx<'_>) -> Result<Timestamp> {
    Ok(ctx.now.saturating_add(ctx.operational()?.airlock_window))
}

pub(crate) fn seal_join_request_ctx(
    ctx: &mut Ctx<'_>,
    key: AdmissionPublicKey,
    key_package: rtk_proto::KeyPackageRef,
    note: String,
    expires: Timestamp,
) -> Result<EncryptedJoinRequest> {
    let identity = ctx.identity()?;
    let requester = ctx.principal()?;
    let device = ctx.inner.device;
    let request = Signed::sign(
        JoinRequestData {
            space: key.space,
            requester,
            device,
            key_package,
            client_class: identity.certificate.statement.client_class,
            note,
            expires,
            egress: ctx.tx.get("prepared-join-egress", key.space.as_bytes())?,
            card: crate::IdentityCard::of(ctx, requester)?,
        },
        ctx.inner.keys().signing(),
    )?;
    let aad = rtk_codec::to_vec(&(key.clone(), requester, device))?;
    let envelope = rtk_crypto::hpke_seal(
        &key.public,
        b"ratatoskr.join-request",
        &aad,
        &rtk_codec::to_vec(&request)?,
    )?;
    Ok(EncryptedJoinRequest {
        key,
        requester,
        device,
        envelope,
    })
}
