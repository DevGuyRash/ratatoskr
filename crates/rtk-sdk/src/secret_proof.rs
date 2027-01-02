//! A gift outside its space (PRD §7.11 S1, §3.9). Its maker signs that it stands, or that it is
//! over, for each device that carries it. A carrier passes on that one statement and never the
//! source roster, a feed page or the maker's other handles.
//!
//! The maker does not know who carries. So a carrier says it ([`Word::Carrying`]), when it forwards
//! a gift and again while it carries. That is a hint and no right: the maker checks at every proof
//! whether that device may still share, and an entry nobody repeats is renewed no more after
//! [`CARRYING_LASTS`]. An end goes to every carrier known until the gift expires, before any
//! renewal and in a message of its own, also to one that lost the right to share.
//!
//! An end does not depend on a carrier. The maker also says it to the final recipients themselves, in
//! the direct conversation in which each of them agreed to the gift.
use crate::endpoint::Ctx;
use crate::outbox::{self, EntryState};
use crate::secret_standing::{self, GivenSecret, SecretEnd, SecretGift, SecretStanding};
use crate::{Compose, OutboxId, Result, SdkError, SpaceState};
use rtk_proto::{Audience, ControlPayload, Payload, SecretPayload, Signed};
use rtk_types::{
    DeviceId, DurationMs, HasOutcome, MessageRef, Outcome, PrincipalId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const CONTROL: &str = "rtk.secret.standing/1";
/// How old a proof is when the maker gives the next one, and how often a carrier asks for one.
const RENEWED: DurationMs = DurationMs::from_mins(2);
/// How long the maker renews for a carrier that says nothing more.
const CARRYING_LASTS: DurationMs = DurationMs::from_hours(1);
/// How old the maker's last word is when a carrier takes it for missing and asks. The maker renews
/// before that, and the word still counts long enough for an answer.
const LOW: DurationMs = DurationMs::from_mins(3);
const CARRYING_REPEATED: DurationMs = DurationMs::from_mins(15);
/// How many gifts of one maker a device can carry out of a space. The carrier refuses one more
/// before it hands it over, and the maker keeps to it whatever a carrier says.
const MOST_CARRIED: usize = 256;
/// How many proofs, each about 430 bytes, one message holds.
const PROOFS_EACH: usize = 64;

const SOURCE: &str = "secret-proof-source";
const ROOT: &str = "secret-proof-root";
const LAST: &str = "secret-proof-last";
const ROUTE: &str = "secret-proof-route";
const CANDIDATE: &str = "secret-proof-candidate";
const MAKER: &str = "secret-proof-maker";
/// A proof that could not be processed because a local record was unreadable.
const RETRY: &str = "secret-proof-retry";
const PENDING: &str = "secret-proof-unchecked";
const HERE: &str = "secret-proof-here";
/// At the maker: what a device carries, by the source space and that device.
const CARRIER: &str = "secret-proof-carrier";
/// At the maker: whom a gift may be carried to, by its message, and who heard its end directly.
const FINAL: &str = "secret-proof-final";
/// At a carrier: what it said last that it carries, by the source space and the maker's device.
const TOLD: &str = "secret-proof-told";

pub(crate) use rtk_proto::SecretProof as Proof;
/// The digest of the exact payload that is carried.
type Subject = [u8; 32];

#[derive(Serialize, Deserialize)]
enum Word {
    /// From the maker to a carrier, and from there to the recipient.
    Proofs(Vec<Signed<Proof>>),
    /// Everything of this maker's that the sending device carries out of this space.
    Carrying(BTreeSet<Subject>),
}

/// Only a nonempty batch of ends may pass a pending membership confirmation.
pub(crate) fn only_ends(body: &[u8]) -> bool {
    matches!(rtk_codec::from_slice(body), Ok(Word::Proofs(proofs))
        if !proofs.is_empty() && proofs.iter().all(|proof| proof.statement.end.is_some()))
}

#[derive(Serialize, Deserialize)]
struct Route {
    /// As its own space knows it.
    gift: SecretGift,
    subject: Subject,
    space: SpaceId,
    recipients: BTreeSet<PrincipalId>,
    last: Option<OutboxId>,
    sent: Option<[u8; 32]>,
}
#[derive(Serialize, Deserialize)]
struct Carrier {
    principal: PrincipalId,
    /// What it carries, as it said last, and when that was.
    subjects: BTreeSet<Subject>,
    said: Timestamp,
    /// The date of the last renewal, and its message where it went to another device.
    renewed: Option<(Timestamp, Option<OutboxId>)>,
    ended: BTreeMap<Subject, Option<OutboxId>>,
}
#[derive(Serialize, Deserialize)]
struct Final {
    gift: SecretGift,
    devices: BTreeSet<DeviceId>,
    /// By [`rtk_proto::qualified_device`]: two people's devices can have one number, and each hears it.
    ended: BTreeMap<DeviceId, OutboxId>,
}
#[derive(Serialize, Deserialize)]
struct Told {
    at: Timestamp,
    subjects: BTreeSet<Subject>,
    sent: OutboxId,
}

/// Whether `gift` came from a space this device is not in, so that its maker's word is carried.
pub(crate) fn is_carried(gift: &SecretGift) -> Result<bool> {
    Ok(gift.space == rtk_proto::secret_scope(gift.handle, gift.generation)?)
}

fn joined(first: &[u8], second: &[u8]) -> Vec<u8> {
    [first, second].concat()
}
fn route_key(subject: &Subject, space: SpaceId) -> Vec<u8> {
    joined(subject, space.as_bytes())
}
/// Whether a message is on its way, or arrived.
fn went(ctx: &Ctx<'_>, id: OutboxId) -> Result<bool> {
    Ok(!outbox::load(ctx.tx, id)?.is_some_and(|e| matches!(e.state, EntryState::Failed(_))))
}
fn queue(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    to: BTreeSet<PrincipalId>,
    word: &Word,
) -> Result<OutboxId> {
    let thread = crate::space::load(ctx.tx, space)?.main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(word)?,
        }),
    );
    compose.audience = Audience::Principals(to);
    let id = outbox::queue(ctx, compose)?;
    if matches!(word, Word::Proofs(proofs) if proofs.iter().all(|p| p.statement.end.is_some())) {
        outbox::go_first(ctx.tx, space)?;
    }
    Ok(id)
}

pub(crate) fn project(mut payload: SecretPayload) -> Result<SecretPayload> {
    let signed = payload.authority.as_mut().ok_or(Outcome::PolicyDenied)?;
    signed.signature = signed
        .statement
        .forward_signature
        .ok_or(Outcome::UnsupportedForRecipient)?;
    signed.statement = signed.statement.for_delivery()?;
    Ok(payload)
}

/// Only a party in the creating space knows the return route.
pub(crate) fn source(ctx: &Ctx<'_>, gift: SecretGift) -> Result<SecretGift> {
    Ok(ctx
        .tx
        .get(SOURCE, &rtk_codec::to_vec(&gift)?)?
        .unwrap_or(gift))
}

pub(crate) fn root(ctx: &Ctx<'_>, message: MessageRef, payload: &SecretPayload) -> Result<()> {
    let Some(signed) = payload
        .authority
        .as_ref()
        .filter(|a| a.statement.forward_signature.is_some())
    else {
        return Ok(());
    };
    let gift = SecretGift::new(&signed.statement, payload.handle.expiry())?;
    let projected = project(payload.clone())?;
    ctx.tx
        .put(SOURCE, &rtk_codec::to_vec(&gift.for_delivery()?)?, &gift)?;
    let key = crate::store::seq_key(message.space, message.seq);
    if secret_standing::made_here(ctx, &gift)? && !ctx.tx.exists(FINAL, &key)? {
        let devices = signed.statement.onward.iter().flatten().copied().collect();
        let to = Final {
            gift,
            devices,
            ended: BTreeMap::new(),
        };
        ctx.tx.put(FINAL, &key, &to)?;
    }
    ctx.tx.put(
        ROOT,
        &key,
        &(
            Proof::subject(&projected)?,
            Proof::binding(&payload.policy)?,
        ),
    )
}
/// What proves the gift that `message` gave, where it can be carried out of its space.
pub(crate) fn subject(ctx: &Ctx<'_>, message: MessageRef) -> Result<Option<(Subject, [u8; 32])>> {
    ctx.tx
        .get(ROOT, &crate::store::seq_key(message.space, message.seq))
}

/// Run one step by itself. If it fails, what it wrote is undone and the log says why, also where a
/// stored record cannot be read: one gift must never hold back the end of another.
pub(crate) fn apart<T>(
    ctx: &mut Ctx<'_>,
    step: impl FnOnce(&mut Ctx<'_>) -> Result<T>,
) -> Result<Option<T>> {
    ctx.tx.raw().execute_batch("SAVEPOINT secret_proof")?;
    match step(ctx) {
        Ok(done) => {
            ctx.tx.raw().execute_batch("RELEASE secret_proof")?;
            Ok(Some(done))
        }
        Err(error) => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO secret_proof; RELEASE secret_proof")?;
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Delivery,
                "the word on a carried secret waits",
                outcome = error.outcome()
            );
            Ok(None)
        }
    }
}

/// This device's own gifts out of one space that can still be used somewhere.
struct Outward {
    /// What there is to say of each, dated now.
    gifts: BTreeMap<Subject, Proof>,
    /// Whether every one of them could be read.
    whole: bool,
}
fn outward(ctx: &Ctx<'_>, space: SpaceId) -> Result<Outward> {
    let mut all = Outward {
        gifts: BTreeMap::new(),
        whole: true,
    };
    for gifts in secret_standing::given_by(ctx, space, ctx.principal()?)?.into_values() {
        for row in &gifts {
            match outward_proof(ctx, row, &gifts) {
                Ok(proof) => all.gifts.extend(proof.map(|proof| (proof.subject, proof))),
                Err(error) => {
                    all.whole = false;
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Delivery,
                        "whether a given secret stands cannot be told",
                        space,
                        handle = row.gift.handle,
                        outcome = error.outcome()
                    );
                }
            }
        }
    }
    Ok(all)
}
/// What proves `row`, where it is a gift of this device's that can still be used outside its space.
fn leaves(ctx: &Ctx<'_>, row: &GivenSecret) -> Result<Option<(Subject, [u8; 32])>> {
    let gift = row.gift;
    if !row.onward || !secret_standing::made_here(ctx, &gift)? || gift.expires <= ctx.now {
        return Ok(None);
    }
    subject(ctx, row.message)
}
fn outward_proof(
    ctx: &Ctx<'_>,
    row: &GivenSecret,
    generations: &[GivenSecret],
) -> Result<Option<Proof>> {
    let Some((subject, binding)) = leaves(ctx, row)? else {
        return Ok(None);
    };
    let gift = row.gift;
    // Derive the end from precisely the records that govern the maker's own copy.
    let mut end = secret_standing::end(ctx, &gift, generations)?;
    if end.is_none()
        && !secret_standing::stayed(ctx, gift.space, (gift.creator, gift.device), gift.after)?
    {
        end = Some(SecretEnd::CreatorAway);
    }
    Ok(Some(Proof {
        via: ctx.inner.device,
        gift: gift.for_delivery()?,
        subject,
        binding,
        as_of: ctx.clock,
        end,
    }))
}

/// What the maker may date a renewal by: its last complete read of the feed and the log.
enum Read {
    /// It has to read again first.
    Old,
    At(Timestamp),
}
fn read_for(ctx: &Ctx<'_>, space: SpaceId, carrier: &Carrier) -> Result<Read> {
    let Some(at) = secret_standing::read_at(ctx, space)? else {
        return Ok(Read::Old);
    };
    let at = at.min(ctx.clock);
    // A renewal that is as old as the last one would only be followed by the next.
    let soon = ctx.clock.saturating_since(at).as_millis() > RENEWED.as_millis() / 2;
    Ok(if carrier.renewed.is_some() && soon {
        Read::Old
    } else {
        Read::At(at)
    })
}
/// Whether `from` was less than `long` ago. A time that has not come was this clock's while it ran ahead.
fn within(ctx: &Ctx<'_>, from: Timestamp, long: DurationMs) -> bool {
    from <= ctx.clock && ctx.clock.saturating_since(from) < long
}
fn renewal_due(ctx: &Ctx<'_>, space: SpaceId, carrier: &Carrier) -> Result<bool> {
    let there = crate::space::find(ctx.tx, space)?.is_some_and(|record| record.is_operational());
    if !there || !within(ctx, carrier.said, CARRYING_LASTS) {
        return Ok(false);
    }
    Ok(match carrier.renewed {
        Some((at, _)) if !within(ctx, at, RENEWED) => true,
        Some((_, Some(id))) => !went(ctx, id)?,
        Some((_, None)) => false,
        None => true,
    })
}
/// Every carrier this device can read about. An unreadable one holds back no word to the others.
fn carriers(ctx: &mut Ctx<'_>, only: Option<SpaceId>) -> Result<Vec<(SpaceId, DeviceId, Carrier)>> {
    let mut all = Vec::new();
    ctx.recover_records(CARRIER, |ctx, key| {
        if only.is_none_or(|space| key.starts_with(space.as_bytes())) {
            all.extend(ctx.tx.get(CARRIER, key)?);
        }
        Ok(())
    })?;
    Ok(all)
}
/// Two people who carry can have one device number.
fn carrier_key(space: SpaceId, (person, via): (PrincipalId, DeviceId)) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        via.as_bytes(),
        person.as_bytes(),
    ]
    .concat()
}

/// Hand `proofs` to the device they name. This one keeps its own for what it carries itself.
fn hand_over(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (to, via): (PrincipalId, DeviceId),
    proofs: &[Signed<Proof>],
) -> Result<Option<OutboxId>> {
    if (to, via) == (ctx.principal()?, ctx.inner.device) {
        for proof in proofs {
            remember(ctx, proof, ctx.clock)?;
        }
        return Ok(None);
    }
    queue(ctx, space, [to].into(), &Word::Proofs(proofs.to_vec())).map(Some)
}

/// Tell every known carrier of what is over.
fn tell_carriers(ctx: &mut Ctx<'_>, only: Option<SpaceId>) -> Result<Vec<OutboxId>> {
    let mut sent = Vec::new();
    for (space, via, carrier) in carriers(ctx, only)? {
        let ends = apart(ctx, |ctx| end_for(ctx, (space, via), carrier))?;
        sent.extend(ends.into_iter().flatten());
    }
    Ok(sent)
}
fn end_for(
    ctx: &mut Ctx<'_>,
    (space, via): (SpaceId, DeviceId),
    mut carrier: Carrier,
) -> Result<Vec<OutboxId>> {
    let known = outward(ctx, space)?;
    let key = carrier_key(space, (carrier.principal, via));
    let before = carrier.subjects.len();
    if known.whole {
        carrier.subjects.retain(|one| known.gifts.contains_key(one));
        carrier.ended.retain(|one, _| known.gifts.contains_key(one));
        if carrier.subjects.is_empty() {
            ctx.tx.delete(CARRIER, &key)?;
            return Ok(Vec::new());
        }
    }
    let mut proofs = Vec::new();
    for subject in &carrier.subjects {
        let Some(proof) = known.gifts.get(subject).filter(|p| p.end.is_some()) else {
            continue;
        };
        match carrier.ended.get(subject) {
            Some(None) => continue,
            Some(Some(id)) if went(ctx, *id)? => continue,
            _ => {}
        }
        let proof = Proof {
            via,
            ..proof.clone()
        };
        proofs.push(Signed::sign(proof, ctx.inner.keys().signing())?);
    }
    let to = (carrier.principal, via);
    let mut sent = Vec::new();
    for part in proofs.chunks(PROOFS_EACH) {
        let id = hand_over(ctx, space, to, part)?;
        sent.extend(id);
        let subjects = part.iter().map(|proof| (proof.statement.subject, id));
        carrier.ended.extend(subjects);
    }
    if !proofs.is_empty() || carrier.subjects.len() < before {
        ctx.tx.put(CARRIER, &key, &(space, via, carrier))?;
    }
    Ok(sent)
}

/// Tell those a gift may be carried to that it is over, in the direct conversation with each of them:
/// no carrier may be left in the gift's space.
fn tell_recipients(ctx: &mut Ctx<'_>, only: Option<SpaceId>) -> Result<Vec<OutboxId>> {
    /// The record, and what it says to which device.
    type Due = (Vec<u8>, DeviceId, Signed<Proof>);
    let mut due: BTreeMap<(SpaceId, PrincipalId), Vec<Due>> = BTreeMap::new();
    let me = ctx.principal()?;
    ctx.recover_records(FINAL, |ctx, key| {
        let Some(to) = ctx.tx.get::<Final>(FINAL, key)? else {
            return Ok(());
        };
        let gift = to.gift;
        if gift.expires <= ctx.now {
            return ctx.tx.delete(FINAL, key);
        }
        if only.is_some_and(|space| space != gift.space) {
            return Ok(());
        }
        let rows = secret_standing::gifts(ctx, gift.space, gift.handle)?;
        let row = rows.iter().find(|row| {
            row.gift == gift && crate::store::seq_key(row.message.space, row.message.seq) == key
        });
        let Some(proof) = row
            .map(|row| outward_proof(ctx, row, &rows))
            .transpose()?
            .flatten()
            .filter(|proof| proof.end.is_some())
        else {
            return Ok(());
        };
        for device in to.devices {
            for principal in crate::facts::holders(ctx.tx, device)? {
                let told = rtk_proto::qualified_device(principal, device);
                if let Some(sent) = to.ended.get(&told)
                    && went(ctx, *sent)?
                {
                    continue;
                }
                if principal != me
                    && let Some(space) = crate::space::direct_with(ctx, principal)?
                {
                    let signed = Signed::sign(proof.clone(), ctx.inner.keys().signing())?;
                    let ends = due.entry((space, principal)).or_default();
                    ends.push((key.to_vec(), told, signed));
                }
            }
        }
        Ok(())
    })?;
    let mut sent = Vec::new();
    for ((space, principal), ends) in due {
        for part in ends.chunks(PROOFS_EACH) {
            let id = apart(ctx, |ctx| {
                let proofs = part.iter().map(|(_, _, proof)| proof.clone()).collect();
                let id = queue(ctx, space, [principal].into(), &Word::Proofs(proofs))?;
                for (key, device, _) in part {
                    let mut to: Final = ctx.tx.require(FINAL, key, "carried secret")?;
                    to.ended.insert(*device, id);
                    ctx.tx.put(FINAL, key, &to)?;
                }
                Ok(id)
            })?;
            sent.extend(id);
        }
    }
    Ok(sent)
}

/// Say again to a device that carries, and may, that what it carries stands. Only [`speak`] asks.
fn renew_for(
    ctx: &mut Ctx<'_>,
    (space, via): (SpaceId, DeviceId),
    mut carrier: Carrier,
) -> Result<Vec<OutboxId>> {
    if !renewal_due(ctx, space, &carrier)? {
        return Ok(Vec::new());
    }
    let Read::At(as_of) = read_for(ctx, space, &carrier)? else {
        return Ok(Vec::new());
    };
    let gate = crate::secret_gate::gate_state(ctx, space, "secret:create");
    let shares =
        |policy: &crate::SpacePolicy| policy.holds_at(carrier.principal, "secret:share", ctx.now);
    if !crate::receive::verdict(gate)?.is_ok_and(|state| state.require().is_ok())
        || !shares(&crate::space::load(ctx.tx, space)?.policy)
    {
        return Ok(Vec::new());
    }
    let mut proofs = Vec::new();
    for (subject, proof) in outward(ctx, space)?.gifts {
        if proof.end.is_some()
            || !carrier.subjects.contains(&subject)
            || !secret_standing::stayed(
                ctx,
                space,
                (carrier.principal, via),
                source(ctx, proof.gift)?.after,
            )?
        {
            continue;
        }
        let proof = Proof {
            via,
            as_of,
            ..proof
        };
        proofs.push(Signed::sign(proof, ctx.inner.keys().signing())?);
    }
    let to = (carrier.principal, via);
    let mut sent = Vec::new();
    for part in proofs.chunks(PROOFS_EACH) {
        let id = hand_over(ctx, space, to, part)?;
        sent.extend(id);
        carrier.renewed = Some((as_of, id));
    }
    if !proofs.is_empty() {
        ctx.tx
            .put(CARRIER, &carrier_key(space, to), &(space, via, carrier))?;
    }
    Ok(sent)
}

/// Whether a carrier waits only because this maker has not read its space's feed and log lately.
pub(crate) fn waits_for_read(ctx: &mut Ctx<'_>) -> Result<bool> {
    for (space, _, carrier) in carriers(ctx, None)? {
        if renewal_due(ctx, space, &carrier)?
            && matches!(read_for(ctx, space, &carrier)?, Read::Old)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `via` says that `subjects` is all it carries out of `space`. Only what this device gave there
/// counts. A gift it names no longer is over by what it heard, or it cannot reach the recipient.
fn carrying(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (principal, via): (PrincipalId, DeviceId),
    said: BTreeSet<Subject>,
) -> Result<()> {
    let mut subjects = BTreeSet::new();
    for row in secret_standing::given_by(ctx, space, ctx.principal()?)?
        .values()
        .flatten()
    {
        let ours = leaves(ctx, row)?.map(|(subject, _)| subject);
        subjects.extend(ours.filter(|one| said.contains(one)));
    }
    let key = carrier_key(space, (principal, via));
    let old = ctx.tx.get::<(SpaceId, DeviceId, Carrier)>(CARRIER, &key);
    // One that cannot be read is written anew here.
    let old = old.ok().flatten().map(|(_, _, old)| old);
    let had = |one: &Subject| old.as_ref().is_some_and(|old| old.subjects.contains(one));
    let subjects: BTreeSet<_> = subjects.into_iter().take(MOST_CARRIED).collect();
    if subjects.is_empty() {
        return ctx.tx.delete(CARRIER, &key);
    }
    let new = !subjects.iter().all(had);
    let carrier = Carrier {
        principal,
        subjects,
        said: ctx.clock,
        renewed: old.and_then(|old| old.renewed).filter(|_| !new),
        // It asks while it has no word that a gift is over, so an end said before is said again.
        ended: BTreeMap::new(),
    };
    ctx.tx.put(CARRIER, &key, &(space, via, carrier))
}

fn remember(ctx: &Ctx<'_>, proof: &Signed<Proof>, delivered: Timestamp) -> Result<()> {
    let p = &proof.statement;
    if p.end.is_none() && p.as_of > delivered.saturating_add(crate::governance::CLOCK_SKEW) {
        return Ok(());
    }
    if let Some(old) = ctx.tx.get::<Signed<Proof>>(LAST, &p.subject)? {
        let prior = old.statement;
        // A terminal observation cannot be undone by a later live statement.
        if prior.end.is_some() && p.end.is_none()
            || prior.end.is_some() == p.end.is_some() && prior.as_of > p.as_of
        {
            return Ok(());
        }
    }
    ctx.tx.put(LAST, &p.subject, proof)
}

/// The maker's word to this device, on a gift it carries out of `space`.
fn heard(ctx: &Ctx<'_>, space: SpaceId, proof: &Signed<Proof>, at: Timestamp) -> Result<()> {
    let p = &proof.statement;
    let gift = source(ctx, p.gift)?;
    if gift.space != space {
        return Ok(());
    }
    for row in secret_standing::gifts(ctx, space, gift.handle)? {
        if row.gift == gift
            && subject(ctx, row.message)? == Some((p.subject, p.binding))
            && let Ok(key) = crate::receive::verdict(crate::facts::device_key(
                ctx.tx,
                ctx.now,
                &ctx.inner.trust,
                gift.creator,
                gift.device,
            ))?
            && proof.verify(&key).is_ok()
        {
            return remember(ctx, proof, at);
        }
    }
    Ok(())
}

/// The maker's word on one carried gift, to be passed on.
struct Due {
    key: Vec<u8>,
    route: Route,
    proof: Signed<Proof>,
    digest: [u8; 32],
}
/// Whether the maker's latest word on `route` has to be passed on. Only an end goes without the right
/// to share.
fn due(ctx: &mut Ctx<'_>, key: &[u8], route: Route, proof: Signed<Proof>) -> Result<Option<Due>> {
    let digest = rtk_proto::tagged_digest("ratatoskr.secret.proof-sent", &proof)?;
    if route.sent == Some(digest)
        && let Some(last) = route.last
        && went(ctx, last)?
    {
        return Ok(None);
    }
    if proof.statement.end.is_none() {
        crate::secret_gate::gate_state(ctx, route.gift.space, "secret:share")?.require()?;
        secret_standing::require(ctx, &route.gift)?;
    }
    Ok(Some(Due {
        key: key.to_vec(),
        route,
        proof,
        digest,
    }))
}
/// Pass on words that go to the same recipients in as few messages as they fit in.
fn send(ctx: &mut Ctx<'_>, words: Vec<Due>) -> Result<Vec<OutboxId>> {
    let mut together: BTreeMap<_, Vec<Due>> = BTreeMap::new();
    for word in words {
        let to = (word.route.space, word.route.recipients.clone());
        together.entry(to).or_default().push(word);
    }
    let mut sent = Vec::new();
    for ((space, to), mut words) in together {
        while !words.is_empty() {
            let part = words.split_off(words.len().saturating_sub(PROOFS_EACH));
            let id = apart(ctx, |ctx| {
                let proofs = part.iter().map(|word| word.proof.clone()).collect();
                let id = queue(ctx, space, to.clone(), &Word::Proofs(proofs))?;
                for word in part {
                    let route = Route {
                        last: Some(id),
                        sent: Some(word.digest),
                        ..word.route
                    };
                    ctx.tx.put(ROUTE, &word.key, &route)?;
                }
                Ok(id)
            })?;
            sent.extend(id);
        }
    }
    Ok(sent)
}

/// Whether the maker has already ended this exact projected gift.
pub(crate) fn ended(ctx: &Ctx<'_>, payload: &SecretPayload) -> Result<bool> {
    let last = ctx
        .tx
        .get::<Signed<Proof>>(LAST, &Proof::subject(payload)?)?;
    Ok(last.is_some_and(|proof| proof.statement.end.is_some()))
}

/// Whether this device has room to carry this gift out of its space.
pub(crate) fn may_carry(
    ctx: &mut Ctx<'_>,
    gift: SecretGift,
    payload: &SecretPayload,
) -> Result<()> {
    let subject = Proof::subject(payload)?;
    let (mut loads, unread) = carried(ctx)?;
    if let Some(outcome) = unread {
        // It may hold a place too, so nobody can say that one is free.
        return Err(outcome.into());
    }
    let others = loads.remove(&(gift.space, (gift.creator, gift.device)));
    let mut subjects = others.map(|load| load.subjects).unwrap_or_default();
    subjects.insert(subject);
    if subjects.len() > MOST_CARRIED {
        return Err(SdkError::CarriesEnough);
    }
    Ok(())
}

/// This device forwarded `payload` into `space`. Its maker is told in the same transaction, and
/// a recent word of the maker goes along after the message. Returns whether there was one.
pub(crate) fn carry(
    ctx: &mut Ctx<'_>,
    gift: SecretGift,
    payload: &SecretPayload,
    space: SpaceId,
    recipients: BTreeSet<PrincipalId>,
) -> Result<bool> {
    let subject = Proof::subject(payload)?;
    let key = route_key(&subject, space);
    let route = Route {
        gift,
        subject,
        space,
        recipients,
        last: None,
        sent: None,
    };
    ctx.tx.put(ROUTE, &key, &route)?;
    speak(ctx)?;
    if let Some(proof) = ctx.tx.get::<Signed<Proof>>(LAST, &subject)?
        && proof
            .statement
            .as_of
            .is_fresh(ctx.now, ctx.bounds()?.revocation_feed_freshness())
    {
        let words = due(ctx, &key, route, proof)?.into_iter().collect();
        send(ctx, words)?;
        return Ok(true);
    }
    Ok(false)
}

/// Whether this device forwarded the gift that its own `message` gave into `space`.
pub(crate) fn carried_into(ctx: &Ctx<'_>, message: MessageRef, space: SpaceId) -> Result<bool> {
    match subject(ctx, message)? {
        Some((subject, _)) => ctx.tx.exists(ROUTE, &route_key(&subject, space)),
        None => Ok(false),
    }
}

/// What this device carries of one maker's out of one space, and has not heard the end of.
struct Load {
    subjects: BTreeSet<Subject>,
    /// Whether the maker's last word on one of them runs out.
    low: bool,
}
/// What this device carries, by space and maker.
type Loads = BTreeMap<(SpaceId, (PrincipalId, DeviceId)), Load>;
/// All it carries, and why it cannot read all of it, if so.
fn carried(ctx: &mut Ctx<'_>) -> Result<(Loads, Option<Outcome>)> {
    let mut all = BTreeMap::new();
    let mut unread = None;
    let mut count = |ctx: &mut Ctx<'_>, key: &[u8]| {
        let Some(route) = ctx.tx.get::<Route>(ROUTE, key)? else {
            return Ok(());
        };
        let gone = crate::space::find(ctx.tx, route.space)?
            .is_none_or(|there| matches!(there.state, SpaceState::Removed | SpaceState::Closed));
        if gone || route.gift.expires <= ctx.now {
            return ctx.tx.delete(ROUTE, key);
        }
        let last = ctx.tx.get::<Signed<Proof>>(LAST, &route.subject)?;
        if last.as_ref().is_some_and(|p| p.statement.end.is_some()) {
            return Ok(());
        }
        let load = all
            .entry((route.gift.space, (route.gift.creator, route.gift.device)))
            .or_insert_with(|| Load {
                subjects: BTreeSet::new(),
                low: false,
            });
        load.subjects.insert(route.subject);
        load.low |= last.is_none_or(|p| !within(ctx, p.statement.as_of, LOW));
        Ok(())
    };
    ctx.recover_records(ROUTE, |ctx, key| {
        count(ctx, key).inspect_err(|error: &SdkError| unread = Some(error.outcome()))
    })?;
    Ok((all, unread))
}

/// Say to each maker what this device carries: at once when that grows, now and then while it
/// does, and again when the last word of one runs out. So a maker that lost its records learns
/// it anew.
fn tell_makers(ctx: &mut Ctx<'_>) -> Result<Vec<OutboxId>> {
    let mut sent = Vec::new();
    for ((space, maker), load) in carried(ctx)?.0 {
        let id = apart(ctx, |ctx| {
            if maker == (ctx.principal()?, ctx.inner.device) {
                carrying(ctx, space, maker, load.subjects)?;
                return Ok(None);
            }
            let key = carrier_key(space, maker);
            if let Some(told) = ctx.tx.get::<Told>(TOLD, &key)? {
                let state = outbox::load(ctx.tx, told.sent)?.map(|entry| entry.state);
                let again = if load.low { RENEWED } else { CARRYING_REPEATED };
                let waits = matches!(
                    state,
                    Some(EntryState::Queued | EntryState::Prepared { .. })
                );
                if load.subjects.is_subset(&told.subjects) && (waits || within(ctx, told.at, again))
                {
                    return Ok(None);
                }
            }
            let word = Word::Carrying(load.subjects.clone());
            let id = queue(ctx, space, [maker.0].into(), &word)?;
            let told = Told {
                at: ctx.clock,
                subjects: load.subjects,
                sent: id,
            };
            ctx.tx.put(TOLD, &key, &told)?;
            Ok(Some(id))
        })?;
        sent.extend(id.flatten());
    }
    Ok(sent)
}

/// Pass on to the recipients what their makers said last: only the ends, or only the rest.
fn pass_on(ctx: &mut Ctx<'_>, ends: bool) -> Result<Vec<OutboxId>> {
    let mut words = Vec::new();
    // An unreadable record, or a right that is gone, holds back only its own word.
    ctx.recover_records(ROUTE, |ctx, key| {
        let Some(route) = ctx.tx.get::<Route>(ROUTE, key)? else {
            return Ok(());
        };
        if let Some(proof) = ctx.tx.get::<Signed<Proof>>(LAST, &route.subject)?
            && proof.statement.end.is_some() == ends
            && crate::space::find(ctx.tx, route.space)?.is_some_and(|s| s.is_operational())
        {
            words.extend(due(ctx, key, route, proof)?);
        }
        Ok(())
    })?;
    send(ctx, words)
}

/// Say what is over: of this device's own gifts to every known carrier and to whom they may have been
/// carried, and of those it carries to their recipients. Everything else comes after that.
pub(crate) fn ends(ctx: &mut Ctx<'_>, own: Option<SpaceId>) -> Result<Vec<OutboxId>> {
    let mut sent = apart(ctx, |ctx| tell_carriers(ctx, own))?.unwrap_or_default();
    sent.extend(apart(ctx, |ctx| tell_recipients(ctx, own))?.unwrap_or_default());
    sent.extend(apart(ctx, |ctx| pass_on(ctx, true))?.unwrap_or_default());
    Ok(sent)
}

/// Say what is over, then what this device carries, and only then what stands. This is the one
/// way to a renewal, so none can go ahead of an end.
fn speak(ctx: &mut Ctx<'_>) -> Result<Vec<OutboxId>> {
    let mut sent = ends(ctx, None)?;
    sent.extend(apart(ctx, tell_makers)?.unwrap_or_default());
    for (space, via, carrier) in carriers(ctx, None)? {
        let words = apart(ctx, |ctx| renew_for(ctx, (space, via), carrier))?;
        sent.extend(words.unwrap_or_default());
    }
    Ok(sent)
}

/// Everything there is to say now about gifts outside their space: as their maker and as a
/// carrier.
pub(crate) fn keep(ctx: &mut Ctx<'_>) -> Result<Vec<OutboxId>> {
    ctx.recover_records(RETRY, |ctx, key| {
        let (space, at, proof) = ctx.tx.require(RETRY, key, "delayed proof")?;
        take(ctx, space, at, &proof)?;
        ctx.tx.delete(RETRY, key)
    })?;
    let mut sent = speak(ctx)?;
    sent.extend(apart(ctx, |ctx| pass_on(ctx, false))?.unwrap_or_default());
    Ok(sent)
}

#[derive(Serialize, Deserialize)]
struct Delivery {
    message: MessageRef,
    subject: [u8; 32],
}

fn candidate_key(subject: &Subject, space: SpaceId, via: DeviceId) -> Vec<u8> {
    joined(&route_key(subject, space), via.as_bytes())
}
/// The devices that forwarded `payload` into `space` and are there now.
pub(crate) fn forwarders(
    ctx: &mut Ctx<'_>,
    payload: &SecretPayload,
    space: SpaceId,
) -> Result<Vec<(DeviceId, PrincipalId)>> {
    let prefix = route_key(&Proof::subject(payload)?, space);
    let rows = ctx
        .tx
        .scan::<(MessageRef, SecretGift)>(CANDIDATE, &prefix)?;
    let from = |device: DeviceId| {
        let key = joined(&prefix, device.as_bytes());
        rows.iter().any(|(row, _)| *row == key)
    };
    Ok(crate::space::roster(ctx, space)?
        .into_iter()
        .filter(|member| from(member.device))
        .map(|member| (member.device, member.principal))
        .collect())
}

pub(crate) fn arrived(
    ctx: &Ctx<'_>,
    gift: SecretGift,
    message: MessageRef,
    via: DeviceId,
    payload: &SecretPayload,
) -> Result<()> {
    let digest = Proof::subject(payload)?;
    let key = candidate_key(&digest, message.space, via);
    if !ctx.tx.exists(CANDIDATE, &key)? {
        ctx.tx.put(CANDIDATE, &key, &(message, gift))?;
    }
    Ok(())
}

/// Until the original maker has vouched for the precise carried payload,
/// no unverified copy selects a local space or takes the place of another.
pub(crate) fn check_delivery(ctx: &Ctx<'_>, given: &GivenSecret) -> Result<()> {
    let Some(local) = delivery(ctx, &given.gift)? else {
        if secret_standing::given_by(ctx, given.gift.space, given.gift.creator)?
            .get(&given.gift.handle)
            .is_some_and(|roots| roots.iter().any(|root| root.gift == given.gift))
        {
            return Ok(());
        }
        return Err(Outcome::PolicyInputStale.into());
    };
    let m = given.message;
    let held = crate::receive::message(ctx.tx, m.space, m.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let Payload::Secret(payload) = crate::receive::held_body(ctx.tx, &held)?.payload else {
        return Err(Outcome::NotVisible.into());
    };
    // Whose copy it is does not matter: the maker's word covers this exact payload.
    if m.space != local.message.space || Proof::subject(&payload)? != local.subject {
        return Err(Outcome::SignatureInvalid.into());
    }
    Ok(())
}

fn maker_row((person, device): (PrincipalId, DeviceId)) -> Vec<u8> {
    joined(person.as_bytes(), device.as_bytes())
}
pub(crate) fn verified_maker(
    ctx: &mut Ctx<'_>,
    maker: (PrincipalId, DeviceId),
    key: rtk_crypto::VerifyingKey,
) -> Result<()> {
    let maker = maker_row(maker);
    ctx.tx.put(MAKER, &maker, &key)?;
    ctx.recover_records(PENDING, |ctx, index| {
        if index.starts_with(&maker) {
            let (space, at, proof) = ctx.tx.require(PENDING, index, "unchecked proof")?;
            ctx.tx.delete(PENDING, index)?;
            receive_one(ctx, space, at, &proof)?;
        }
        Ok(())
    })
}
fn delivery(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<Option<Delivery>> {
    ctx.tx.get(HERE, &rtk_codec::to_vec(gift)?)
}
pub(crate) fn local_space(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<SpaceId> {
    Ok(delivery(ctx, gift)?.map_or(gift.space, |d| d.message.space))
}

pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (sender, device): (PrincipalId, DeviceId),
    at: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    match rtk_codec::from_slice(bytes) {
        Ok(Word::Proofs(mut proofs)) => {
            proofs.sort_by_key(|proof| proof.statement.end.is_none());
            for proof in proofs {
                let via = proof.statement.via;
                if via == ctx.inner.device || via == device {
                    receive_one(ctx, space, at, &proof)?;
                }
            }
            Ok(())
        }
        Ok(Word::Carrying(subjects)) => carrying(ctx, space, (sender, device), subjects),
        Err(_) => {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Delivery,
                "a word on carried secrets cannot be read",
                space,
                sender,
                device
            );
            Ok(())
        }
    }
}

/// Retry a failed entry locally, even if the maker goes away. Keep its original delivery time
/// and check it again before it counts. Independent rows preserve an end across later renewals.
fn receive_one(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    at: Timestamp,
    proof: &Signed<Proof>,
) -> Result<()> {
    if apart(ctx, |ctx| take(ctx, space, at, proof))?.is_none() {
        let digest = rtk_proto::tagged_digest("ratatoskr.secret.proof-retry", proof)?;
        let key = [
            space.as_bytes().as_slice(),
            &[u8::from(proof.statement.end.is_none())],
            &digest,
        ]
        .concat();
        if !ctx.tx.exists(RETRY, &key)? {
            ctx.tx.put(RETRY, &key, &(space, at, proof))?;
        }
    }
    Ok(())
}

fn take(ctx: &Ctx<'_>, space: SpaceId, at: Timestamp, proof: &Signed<Proof>) -> Result<()> {
    let p = &proof.statement;
    if p.via == ctx.inner.device {
        heard(ctx, space, proof, at)?;
        // Another person who forwarded it here can have this device's number.
        let copy = candidate_key(&p.subject, space, p.via);
        let Some((message, _)) = ctx.tx.get::<(MessageRef, SecretGift)>(CANDIDATE, &copy)? else {
            return Ok(());
        };
        let held = crate::receive::message(ctx.tx, message.space, message.seq)?;
        let me = ctx.principal()?;
        if held.is_none_or(|held| held.sender == me) {
            return Ok(());
        }
    }
    apply(ctx, space, at, proof)
}

pub(crate) fn maker_key(
    ctx: &Ctx<'_>,
    gift: &SecretGift,
) -> Result<Option<rtk_crypto::VerifyingKey>> {
    if crate::facts::load(ctx.tx, gift.creator)?.is_some() {
        Ok(crate::receive::verdict(crate::facts::device_key(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            gift.creator,
            gift.device,
        ))?
        .ok())
    } else {
        ctx.tx.get(MAKER, &maker_row((gift.creator, gift.device)))
    }
}
fn apply(ctx: &Ctx<'_>, space: SpaceId, at: Timestamp, proof: &Signed<Proof>) -> Result<()> {
    let p = &proof.statement;
    let gift = p.gift;
    let carried = candidate_key(&p.subject, space, p.via);
    let carried = match ctx
        .tx
        .get::<(MessageRef, SecretGift)>(CANDIDATE, &carried)?
    {
        Some(copy) => Some(copy).filter(|(message, _)| message.space == space),
        // The maker itself says that it is over, whichever way a copy came here.
        None if p.via == gift.device && p.end.is_some() => ctx
            .tx
            .scan::<(MessageRef, SecretGift)>(CANDIDATE, &p.subject)?
            .into_iter()
            .map(|(_, copy)| copy)
            .find(|(_, of)| *of == gift),
        None => None,
    };
    let Some((message, _)) = carried.filter(|(_, of)| *of == gift) else {
        return Ok(());
    };
    let Some(key) = maker_key(ctx, &gift)? else {
        // A renewal must not replace an unchecked end before we learn the maker's key.
        let index = [
            maker_row((gift.creator, gift.device)).as_slice(),
            &[u8::from(p.end.is_none())],
            p.subject.as_slice(),
        ]
        .concat();
        return ctx.tx.put(PENDING, &index, &(space, at, proof));
    };
    // Any member that forwarded this very payload can bring the maker's word. The gift is used in
    // the space it was taken in, whichever way the word comes.
    let here = delivery(ctx, &gift)?;
    if here.as_ref().is_some_and(|d| d.subject != p.subject) || proof.verify(&key).is_err() {
        return Ok(());
    }
    remember(ctx, proof, at)?;
    let replaces = match here {
        None => true,
        // The copy in the other space was refused, so this one takes its place.
        Some(d) => {
            d.message.space != message.space
                && !crate::secret_consent::taken_or_waits(ctx, &gift, d.message)?
        }
    };
    if replaces {
        let here = Delivery {
            message,
            subject: p.subject,
        };
        ctx.tx.put(HERE, &rtk_codec::to_vec(&gift)?, &here)?;
    }
    Ok(())
}

/// Whether a carried copy can be handed to the custodian now, as far as the maker's word goes:
/// a recent one is here, for the space the copy came in.
pub(crate) fn vouched(ctx: &Ctx<'_>, given: &GivenSecret) -> Result<bool> {
    let Some(local) = delivery(ctx, &given.gift)? else {
        return Ok(false);
    };
    let bound = ctx.bounds()?.revocation_feed_freshness();
    let proof = ctx.tx.get::<Signed<Proof>>(LAST, &local.subject)?;
    Ok(local.message.space == given.message.space
        && proof.is_some_and(|proof| {
            let p = &proof.statement;
            p.end.is_some() || p.as_of.is_fresh(ctx.now, bound)
        }))
}

pub(crate) fn standing(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<Option<SecretStanding>> {
    let Some(local) = delivery(ctx, gift)? else {
        return Ok(None);
    };
    let space = local.message.space;
    let proof = ctx.tx.get::<Signed<Proof>>(LAST, &local.subject)?;
    // A carrier that is gone or silent ends nothing: its last word runs out, and another can bring one.
    if let Some(end) = proof.as_ref().and_then(|p| p.statement.end) {
        return Ok(Some(SecretStanding::Ended(end)));
    }
    if ctx.now >= gift.expires {
        return Ok(Some(SecretStanding::Ended(SecretEnd::Expired)));
    }
    if !secret_standing::stayed(
        ctx,
        space,
        (ctx.principal()?, ctx.inner.device),
        local.message.seq,
    )? {
        return Ok(Some(SecretStanding::Ended(SecretEnd::Outside)));
    }
    if let Some(given) = secret_standing::delivery_in(ctx, local.message)?
        && secret_standing::burned(ctx, &given, gift)?
    {
        return Ok(Some(SecretStanding::Ended(SecretEnd::Burned)));
    }
    if let Some(proof) = proof
        && let Some(at) = secret_standing::read_at(ctx, space)?
    {
        let as_of = at.min(proof.statement.as_of);
        if proof.statement.gift == *gift
            && as_of.is_fresh(ctx.now, ctx.bounds()?.revocation_feed_freshness())
        {
            return Ok(Some(SecretStanding::Stands { as_of }));
        }
    }
    Ok(Some(SecretStanding::Unknown))
}

/// Whether `gift` came here from a space this device is not in (§7.11 S1).
pub fn is_carried_gift(gift: &SecretGift) -> bool {
    is_carried(gift).unwrap_or(false)
}

impl crate::Endpoint {
    /// Whether a copy that was carried here can be handed to the custodian as far as its maker's word
    /// goes. `None` for a gift of a space this device is in.
    pub async fn carried_word(&self, given: GivenSecret) -> Result<Option<bool>> {
        self.run(move |ctx| {
            is_carried(&given.gift)?
                .then(|| vouched(ctx, &given))
                .transpose()
        })
        .await
    }

    /// Forget who carries this device's gifts, as after the loss of its records.
    #[cfg(feature = "test-support")]
    pub async fn forget_carriers(&self) -> Result<()> {
        self.run(|ctx| ctx.tx.delete_prefix(CARRIER, &[])).await
    }

    /// Authority, journal and passport scope at the receiving endpoint.
    pub async fn secret_local_space(&self, gift: SecretGift) -> Result<SpaceId> {
        self.run(move |ctx| local_space(ctx, &gift)).await
    }

    /// The exact maker signature for the delivery this endpoint verified.
    pub async fn carried_proof(&self, gift: SecretGift) -> Result<Signed<Proof>> {
        self.run(move |ctx| {
            let local = delivery(ctx, &gift)?.ok_or(Outcome::PolicyInputStale)?;
            ctx.tx
                .get::<Signed<Proof>>(LAST, &local.subject)?
                .filter(|p| p.statement.gift == gift && p.statement.subject == local.subject)
                .ok_or_else(|| Outcome::PolicyInputStale.into())
        })
        .await
    }
}
