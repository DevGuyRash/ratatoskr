//! Who may be sent a secret, and what a sealer knows of them before it seals (PRD §7.11 "relay"
//! and "import from another device", §12.9 "Secrets sent to me", §7.6).
//!
//! A sealer reads two things about a recipient. Its custodian key, statement key and class come
//! from its principal's KT entry, proven at a fresh witnessed head, and count only as far as the device
//! itself signed them in its principal's identity journal: whoever runs the log could otherwise name a
//! key of their own beside a genuine device. What it accepts comes from its
//! own endpoint, which alone holds its consent manifest: the sealer offers the uses the secret
//! allows in a sealed control message, and the recipient's endpoint answers whether it would take
//! such a secret from this sender. The answer names no rule. It stands for `consent-freshness`, and without a current one nothing is sealed.
//! The recipient's endpoint applies its manifest again when the secret arrives.
use crate::endpoint::Ctx;
use crate::space::SpaceRecord;
use crate::store::seq_key;
use crate::{BrokerClient, Compose, Endpoint, KtSource, Result, SdkError};
use rtk_crypto::{VerifyingKey, X25519Public};
use rtk_kt::{KtAttribute, KtEntry};
use rtk_proto::{
    ConsentAction, ControlPayload, Payload, SecretAuthority, SecretPayload, Signed,
    SignedAnnotation,
};
use rtk_types::{
    CustodianClass, DeviceId, DurationMs, EnforcementClass, Generation, MessageRef, MraClass,
    Outcome, PrincipalId, SecretHandleId, SpaceId, ThreadId, Timestamp, UseClass,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

pub(crate) const OFFER_CONTROL: &str = "rtk.secret.offer/2";
pub(crate) const ANSWER_CONTROL: &str = "rtk.secret.offer-answer/2";
const CONSENT: &str = "secret-consent";
const ANSWERED: &str = "secret-consent-answered";
/// Secrets sealed to this device's custodian that its driver has not handed over yet.
pub(crate) const RECEIVED: &str = "received-secret";
/// An offer read later than this is history: whoever sent it no longer waits.
const OFFER_AGE: DurationMs = DurationMs::from_mins(5);
/// One sender's repeated offer of the same uses is answered at most this often.
const ANSWER_INTERVAL: DurationMs = DurationMs::from_secs(30);
const MAX_USES: usize = 64;

/// The uses a secret allows, as its recipients' policies judge them.
type Uses = Vec<(String, UseClass)>;

/// What a sealer offers: one generation of one secret, for exactly these uses. An answer names
/// this whole, so it stands for no other secret and no wider one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedSecret {
    /// A creator can ask in a direct conversation for consent to a gift
    /// bound to this delivery alias. Older readers cannot answer for that scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carried_from: Option<SpaceId>,
    /// A yes to one transfer is not consent to another from the same sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer: Option<rtk_types::RequestId>,
    /// A relay carries the creator's original signed statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Signed<SecretAuthority>>,
    /// Device and key pairs in the proposed policy. Empty for a consent-only query.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub custodians: std::collections::BTreeMap<DeviceId, X25519Public>,
    pub handle: SecretHandleId,
    /// What the handle is made of, with its creator ([`rtk_proto::secret_handle_id`]).
    pub nonce: [u8; 32],
    pub generation: Generation,
    /// Whose secret it is.
    pub creator: PrincipalId,
    pub uses: Vec<(String, UseClass)>,
}
impl OfferedSecret {
    fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest("ratatoskr.secret.offered", self)?)
    }
    /// Whether it names a bounded number of uses, and a handle its creator made.
    fn well_formed(&self) -> bool {
        self.custodians.len() <= MAX_USES
            && !self.uses.is_empty()
            && self.uses.len() <= MAX_USES
            && rtk_proto::secret_handle_id(self.creator, &self.nonce)
                .is_ok_and(|handle| handle == self.handle)
    }
}

#[derive(Serialize, Deserialize)]
struct Offer {
    to: BTreeSet<PrincipalId>,
    secret: OfferedSecret,
}
#[derive(Serialize, Deserialize)]
struct Answer {
    /// Whose offer this answers.
    sender: PrincipalId,
    /// The digest of the offered secret.
    secret: [u8; 32],
    /// Why such a secret would be refused, or nothing.
    refusal: Option<Outcome>,
    acceptance: Option<Signed<rtk_proto::SecretAcceptance>>,
}

/// A recipient's standing answer to an offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretConsent {
    /// Why it would refuse such a secret, or nothing.
    pub refusal: Option<Outcome>,
    /// The signed affirmative answer for the sealing custodian.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance: Option<Signed<rtk_proto::SecretAcceptance>>,
    /// When the space's sequencer delivered the answer.
    pub at: Timestamp,
}

/// The custodian a secret for a principal is sealed to, as its KT entry publishes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretRecipient {
    pub principal: PrincipalId,
    pub agent: bool,
    pub device: DeviceId,
    pub custodian_key: X25519Public,
    /// The key the custodian signs relays, reservations and use-ledger entries with.
    pub statement_key: VerifyingKey,
    pub class: CustodianClass,
    /// What stands between the device's agents and their uses, as the device itself declared it
    /// (§12.6); X0, to which no S2 secret is sealed, without a current declaration.
    pub enforcement: EnforcementClass,
}

/// Whether `class` hands the credential to a tool or its destination outside a reviewed adapter.
pub(crate) fn contained(class: UseClass) -> bool {
    matches!(class, UseClass::Mediated(MraClass::Mra4 | MraClass::Mra5))
}
pub(crate) fn uses(payload: &SecretPayload) -> Uses {
    payload
        .handle
        .uses()
        .iter()
        .map(|used| (used.name.clone(), used.class))
        .collect()
}
fn consent_key(space: SpaceId, device: DeviceId, secret: &[u8; 32]) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes(), secret].concat()
}

/// A service principal is a bridge in this build (§17.5). Its own
/// platform credential is local to its custodian, never a shared gift.
pub(crate) fn require_recipient(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    if crate::space::may_be_a_bridge(ctx, principal)? {
        return Err(Outcome::UnsupportedForRecipient.into());
    }
    Ok(())
}

/// The offer, the message and the final handoff all check both principals
/// and every use of a relayed secret (§12.9, F3).
struct Delivery {
    message: MessageRef,
    thread: Option<ThreadId>,
    sender: PrincipalId,
    creator: PrincipalId,
    sealed: bool,
    shared: bool,
    relay: bool,
}

fn consents(ctx: &Ctx<'_>, record: &SpaceRecord, delivery: Delivery, uses: &Uses) -> Result<bool> {
    let mut ask = false;
    let identity = ctx.identity()?;
    let me = ctx.principal()?;
    if delivery.sealed {
        require_recipient(ctx, me)?;
    }
    let mut rules = crate::consent::for_decision(ctx)?;
    let policy = rules.policy.get_or_insert_with(Default::default);
    policy.own_org = policy.own_org.or(Some(identity.credential.statement.org));
    policy.contained_secret_principals.insert(me);
    for sender in BTreeSet::from([delivery.sender, delivery.creator]) {
        let own = sender == me;
        let mut world = crate::consent::world(ctx, record, sender, delivery.thread)?;
        world.shared_space = sender != delivery.creator || delivery.shared;
        world.secret_class = Some(if delivery.sealed { "S2" } else { "S1" }.to_owned());
        world.relayed = delivery.relay;
        for used in uses.iter().map(Some).chain(uses.is_empty().then_some(None)) {
            world.secret_use = used.cloned();
            world.secret_contained =
                delivery.sealed && used.is_some_and(|(_, class)| contained(*class));
            let action = ConsentAction::Secrets;
            let mut result = rules.evaluate(ctx, action, &world, own)?;
            if !own {
                result = crate::consent::at_event(ctx, delivery.message, action, &world, result)?;
            }
            match result {
                rtk_policy::ConsentResult::Ask => ask |= !own,
                rtk_policy::ConsentResult::Allow { .. } => (),
                _ => return Err(Outcome::DeclinedByRecipientPolicy.into()),
            }
        }
    }
    Ok(ask)
}

const PERMITTED: &str = "controller-accepted-offer";

fn permission(
    space: SpaceId,
    sender: PrincipalId,
    creator: PrincipalId,
    handle: SecretHandleId,
    generation: Generation,
    uses: &Uses,
) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.secret.consent-once",
        &(space, sender, creator, handle, generation, uses),
    )?)
}

fn permitted(ctx: &Ctx<'_>, key: &[u8; 32], message: MessageRef) -> Result<()> {
    let Some((expires, used)) = ctx
        .tx
        .get::<(Timestamp, Option<MessageRef>)>(PERMITTED, key)?
    else {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    };
    if used == Some(message) {
        return Ok(());
    }
    if expires <= ctx.clock || used.is_some() {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    ctx.tx.put(PERMITTED, key, &(expires, Some(message)))
}

/// Step 5 for a received `secret` message (§6.4): the space's constraints and this principal's
/// consent.
pub(crate) fn receive(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    thread: ThreadId,
    message: MessageRef,
    payload: &SecretPayload,
) -> Result<()> {
    let uses = uses(payload);
    crate::handoff::check_secret_constraints(ctx, record, &uses)?;
    let me = ctx.principal()?;
    let mut sealed_to_me = false;
    for envelope in &payload.envelopes {
        sealed_to_me |= envelope.device == ctx.inner.device
            || crate::facts::has_device(ctx.tx, me, envelope.device)?;
    }
    let creator = payload
        .authority
        .as_ref()
        .map_or(sender, |a| a.statement.creator);
    let relay = if let Some(a) = &payload.authority {
        creator != sender
            || crate::secret_standing::original(ctx, &a.statement)?
                .is_some_and(|original| original.message != message)
    } else {
        false
    };
    if consents(
        ctx,
        record,
        Delivery {
            message,
            thread: Some(thread),
            sender,
            creator,
            sealed: sealed_to_me,
            shared: true,
            relay,
        },
        &uses,
    )? {
        let authority = &payload
            .authority
            .as_ref()
            .ok_or(Outcome::PolicyDenied)?
            .statement;
        let key = permission(
            record.space,
            sender,
            authority.creator,
            payload.handle.id(),
            authority.generation,
            &uses,
        )?;
        permitted(ctx, &key, message)?;
    }
    Ok(())
}

const TAKEN: &str = "secret-generation-taken";
const RESERVED: &str = "secret-generation-offered";

/// Keep the envelope for this device only. Its creator's message still governs its lifetime.
pub(crate) fn hold(ctx: &Ctx<'_>, message: MessageRef) -> Result<()> {
    if let Some(given) = crate::secret_standing::delivery_in(ctx, message)?
        && given.recipients.contains(&ctx.inner.device)
    {
        ctx.tx
            .put(RECEIVED, &seq_key(message.space, message.seq), &message)?;
    }
    Ok(())
}

/// Whether the carried copy `message` of `gift` is in custody, or may still come to it.
pub(crate) fn taken_or_waits(
    ctx: &Ctx<'_>,
    gift: &crate::SecretGift,
    message: MessageRef,
) -> Result<bool> {
    let slot = rtk_codec::to_vec(&(gift.handle, gift.generation))?;
    Ok(ctx.tx.exists(TAKEN, &slot)?
        || ctx
            .tx
            .exists(RECEIVED, &seq_key(message.space, message.seq))?)
}

/// Answer `sender`'s offer, where it names this principal and still waits.
pub(crate) fn answer(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    annotation: &SignedAnnotation,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    answer_offer(ctx, record, annotation, sender, bytes, None)
}

pub(crate) fn answer_offer(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    annotation: &SignedAnnotation,
    sender: PrincipalId,
    bytes: &[u8],
    decision: Option<rtk_proto::AskAnswer>,
) -> Result<()> {
    // Whatever a member puts in an offer is no fault of this endpoint's.
    let Ok(offer) = rtk_codec::from_slice::<Offer>(bytes) else {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Consent,
            "the offer of a secret cannot be read",
            space = record.space,
            sender
        );
        return Ok(());
    };
    let at = annotation.statement.delivered_at;
    if !offer.secret.well_formed() {
        return Ok(());
    }
    let creator = offer.secret.creator;
    if !offer.to.contains(&ctx.principal()?) || ctx.now.saturating_since(at) > OFFER_AGE {
        return Ok(());
    }
    let secret = offer.secret.digest()?;
    let key = [
        record.space.as_bytes().as_slice(),
        sender.as_bytes(),
        &secret,
    ]
    .concat();
    if ctx
        .tx
        .get::<Timestamp>(ANSWERED, &key)?
        .is_some_and(|last| ctx.now < last.saturating_add(ANSWER_INTERVAL))
    {
        return Ok(());
    }
    // A third party may ask only about a real gift in this space.
    let authorized = if let Some(alias) = offer.secret.carried_from {
        // Never sign for a space that exists: a gift from outside has only this alias here.
        alias == rtk_proto::secret_scope(offer.secret.handle, offer.secret.generation)?
            && sender == creator
            && offer.secret.transfer.is_none()
            && matches!(record.policy.kind, crate::SpaceKind::Direct { .. })
    } else if sender == creator {
        true
    } else if let Some(authority) = &offer.secret.authority {
        let a = &authority.statement;
        a.creator == creator
            && a.space == record.space
            && a.nonce == offer.secret.nonce
            && a.generation == offer.secret.generation
            && a.onward.is_some()
            && crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, a.creator, a.device)
                .is_ok_and(|key| authority.verify(&key).is_ok())
            && crate::secret_standing::original(ctx, a)?.is_some()
    } else {
        false
    };
    let offered_key = offer.secret.custodians.get(&ctx.inner.device).copied();
    if !offer.secret.custodians.is_empty() && offered_key.is_none() {
        return Ok(());
    }
    let recognized = if let Some(key) = offered_key {
        let (records, active) = crate::identity_journal::custody(ctx, ctx.principal()?)?;
        active.contains(&ctx.inner.device)
            && records
                .custodians
                .get(&ctx.inner.device)
                .is_some_and(|own| {
                    own.certificate.statement.custodian_key == key || own.earlier.contains(&key)
                })
    } else {
        true
    };
    let slot = rtk_codec::to_vec(&(offer.secret.handle, offer.secret.generation))?;
    let busy = offer.secret.transfer.is_some()
        && (ctx.tx.exists(TAKEN, &slot)?
            || ctx
                .tx
                .get::<(PrincipalId, [u8; 32], Timestamp)>(RESERVED, &slot)?
                .is_some_and(|(who, id, until)| ctx.now < until && (sender, secret) != (who, id)));
    let refusal = if !recognized {
        Some(Outcome::PolicyInputStale)
    } else if !authorized || busy {
        Some(Outcome::PolicyDenied)
    } else {
        let uses = &offer.secret.uses;
        let checked = crate::receive::verdict(
            crate::handoff::check_secret_constraints(ctx, record, uses).and_then(|()| {
                consents(
                    ctx,
                    record,
                    Delivery {
                        message: annotation.statement.message_ref(),
                        thread: None,
                        sender,
                        creator,
                        sealed: true,
                        shared: true,
                        relay: sender != creator || offer.secret.transfer.is_some(),
                    },
                    uses,
                )
            }),
        )?;
        match (checked, decision) {
            (Err(outcome), _) => Some(outcome),
            (_, Some(rtk_proto::AskAnswer::Deny)) => Some(Outcome::DeclinedByRecipientPolicy),
            (Ok(true), None) => {
                let until = at.saturating_add(OFFER_AGE);
                if ctx.clock < until {
                    crate::consent_ask::hold(
                        ctx,
                        crate::Inquiry {
                            message: annotation.statement.message_ref(),
                            sender,
                            incoming: crate::Incoming::Offer(Box::new(offer.secret)),
                        },
                        until,
                        None,
                        None,
                    )?;
                }
                return Ok(());
            }
            (Ok(_), _) => None,
        }
    };
    let permit = permission(
        record.space,
        sender,
        creator,
        offer.secret.handle,
        offer.secret.generation,
        &offer.secret.uses,
    )?;
    let acceptance = if refusal.is_none() {
        Some(Signed::sign(
            rtk_proto::SecretAcceptance {
                sender,
                custodian_key: offered_key,
                creator,
                recipient: ctx.principal()?,
                device: ctx.inner.device,
                space: offer.secret.carried_from.unwrap_or(record.space),
                handle: offer.secret.handle,
                generation: offer.secret.generation,
                uses: offer.secret.uses,
                at: ctx.now,
            },
            ctx.inner.keys().signing(),
        )?)
    } else {
        None
    };
    let answer = Answer {
        acceptance,
        sender,
        secret,
        refusal,
    };
    let queued = crate::outbox::queue(ctx, control(record, ANSWER_CONTROL, &answer)?);
    // One this principal may not send is no answer; the offer itself stands in the space.
    if crate::receive::verdict(queued)?.is_ok() {
        if decision == Some(rtk_proto::AskAnswer::Allow) && answer.acceptance.is_some() {
            ctx.tx.put(
                PERMITTED,
                &permit,
                &(
                    ctx.clock.saturating_add(ctx.bounds()?.consent_freshness()),
                    None::<MessageRef>,
                ),
            )?;
        }
        if offer.secret.transfer.is_some() && answer.acceptance.is_some() {
            ctx.tx.put(
                RESERVED,
                &slot,
                &(
                    sender,
                    secret,
                    ctx.now.saturating_add(ctx.bounds()?.consent_freshness()),
                ),
            )?;
        }
        ctx.tx.put(ANSWERED, &key, &ctx.now)?;
    }
    Ok(())
}

/// Record the answer of `device` to this principal's offer.
pub(crate) fn answered(
    ctx: &Ctx<'_>,
    space: SpaceId,
    annotation: &SignedAnnotation,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let Ok(answer) = rtk_codec::from_slice::<Answer>(bytes) else {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Consent,
            "the answer to the offer of a secret cannot be read",
            space,
            device
        );
        return Ok(());
    };
    if answer.sender != ctx.principal()? || answer.acceptance.is_some() == answer.refusal.is_some()
    {
        return Ok(());
    }
    ctx.tx.put(
        CONSENT,
        &consent_key(space, device, &answer.secret),
        &SecretConsent {
            acceptance: answer.acceptance,
            refusal: answer.refusal,
            at: annotation.statement.delivered_at,
        },
    )
}

fn control<T: Serialize>(record: &SpaceRecord, name: &str, body: &T) -> Result<Compose> {
    Ok(Compose::new(
        record.space,
        record.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: name.into(),
            body: rtk_codec::to_vec(body)?,
        }),
    ))
}

/// Whether a control accepts a secret from somebody else. A refusal, or this principal's answer
/// to its own other device, rests on no consent.
pub(crate) fn grants_consent(ctx: &Ctx<'_>, name: &str, bytes: &[u8]) -> Result<bool> {
    if name != ANSWER_CONTROL {
        return Ok(false);
    }
    let me = ctx.principal()?;
    let answer: Answer = rtk_codec::from_slice(bytes)?;
    Ok(answer
        .acceptance
        .is_some_and(|given| given.statement.sender != me || given.statement.creator != me))
}

/// Why a secret that waited unsent may not go to its recipients any more (§12.9): this installation
/// withdrew the consent mechanism, or the yes to a secret made here is older than a yes counts. The
/// maker then asks again. A relay settles its own, whose uses are reserved already.
pub(crate) fn unsent_refusal(ctx: &Ctx<'_>, secret: &SecretPayload) -> Result<Option<Outcome>> {
    let Some(authority) = &secret.authority else {
        return Ok(None);
    };
    let gift = crate::SecretGift::new(&authority.statement, secret.handle.expiry())?;
    let me = ctx.principal()?;
    let freshness = ctx.bounds()?.consent_freshness();
    for envelope in &secret.envelopes {
        if envelope.device == ctx.inner.device
            || crate::facts::has_device(ctx.tx, me, envelope.device)?
        {
            continue;
        }
        if let Err(outcome) =
            crate::receive::verdict(crate::withdrawal::require_named(ctx.tx, "consent.manifest"))?
        {
            return Ok(Some(outcome));
        }
        if gift.creator != me {
            continue;
        }
        let mut said = false;
        let mut stands = false;
        for (_, held) in ctx.tx.scan::<SecretConsent>(CONSENT, &[])? {
            if let Some(yes) = &held.acceptance
                && yes.statement.device == envelope.device
                && yes.statement.handle == gift.handle
                && yes.statement.generation == gift.generation
            {
                said = true;
                stands |= held.at.is_fresh(ctx.now, freshness)
                    && yes.statement.at.is_fresh(ctx.now, freshness);
            }
        }
        if said && !stands {
            return Ok(Some(Outcome::PolicyInputStale));
        }
    }
    Ok(None)
}

fn standing(
    ctx: &Ctx<'_>,
    space: SpaceId,
    device: DeviceId,
    secret: &[u8; 32],
    recipient: PrincipalId,
    offered: &OfferedSecret,
) -> Result<Option<SecretConsent>> {
    let freshness = ctx.bounds()?.consent_freshness();
    let Some(held) = ctx
        .tx
        .get::<SecretConsent>(CONSENT, &consent_key(space, device, secret))?
        .filter(|held| held.at.is_fresh(ctx.now, freshness))
    else {
        return Ok(None);
    };
    if let Some(refusal) = &held.refusal {
        // A recipient can decline the offer. It cannot report the outcome of the
        // sender's operation. Check on read too, including answers kept across upgrades.
        if !matches!(
            refusal,
            Outcome::PolicyDenied
                | Outcome::PolicyInputStale
                | Outcome::DeclinedByRecipientPolicy
                | Outcome::UnsupportedForRecipient
        ) {
            use rtk_env::log::{Step, note};
            note!(
                Refused,
                Step::Consent,
                "recipient gave an invalid offer refusal",
                space,
                device
            );
            return Ok(Some(SecretConsent {
                refusal: Some(Outcome::DeclinedByRecipientPolicy),
                ..held
            }));
        }
    } else {
        let Some(signed) = &held.acceptance else {
            return Ok(None);
        };
        if recipient != ctx.principal()? {
            crate::withdrawal::require_named(ctx.tx, "consent.manifest")?;
        }
        let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, recipient, device)?;
        let Ok(proof) = signed.verify(&key) else {
            return Ok(None);
        };
        if proof.sender != ctx.principal()?
            || proof.custodian_key != offered.custodians.get(&device).copied()
            || proof.device != device
            || proof.recipient != recipient
            || proof.creator != offered.creator
            || proof.space != offered.carried_from.unwrap_or(space)
            || proof.handle != offered.handle
            || proof.generation != offered.generation
            || proof.uses != offered.uses
            || !proof.at.is_fresh(ctx.now, freshness)
        {
            return Ok(None);
        }
    }
    Ok(Some(held))
}

/// The custodians `entry` publishes with their statement keys, strongest class first and then the
/// latest. A class is not earned until the entry carries its conformance digest (§25 F2), and a
/// custodian whose device the entry no longer lists is none.
fn custodians(entry: &KtEntry) -> Vec<SecretRecipient> {
    let agent = entry
        .credentials
        .iter()
        .any(|credential| credential.kind == rtk_proto::PrincipalKind::Agent);
    let mut published: Vec<_> = entry
        .custodian_keys
        .iter()
        .filter(|certificate| {
            entry
                .devices
                .iter()
                .any(|listed| listed.device == certificate.device)
        })
        .filter_map(|certificate| {
            let statement_key = entry
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    KtAttribute::CustodianConformance {
                        custodian_key,
                        statement_key,
                        ..
                    } if *custodian_key == certificate.custodian_key => Some(*statement_key),
                    _ => None,
                })?;
            Some((
                certificate.custodian_class,
                std::cmp::Reverse(certificate.issued_at),
                SecretRecipient {
                    principal: entry.principal,
                    agent,
                    device: certificate.device,
                    custodian_key: certificate.custodian_key,
                    statement_key,
                    class: certificate.custodian_class,
                    enforcement: EnforcementClass::X0,
                },
            ))
        })
        .collect();
    published.sort_by_key(|(class, issued, _)| (*class, *issued));
    published.into_iter().map(|(_, _, found)| found).collect()
}

/// Whether `stated`, a device's own signed statement of its custodian, says what KT does.
fn states(stated: &rtk_identity::DeviceCustodian, found: &SecretRecipient) -> bool {
    let certificate = &stated.certificate.statement;
    certificate.device == found.device
        && certificate.custodian_key == found.custodian_key
        && certificate.custodian_class == found.class
        && stated.statement_key == found.statement_key
}

// Both the envelope and the ledger signer must be vouched for by a
// still-active device, with the key it holds now.
fn certified<'a>(
    ctx: &Ctx<'_>,
    records: &'a rtk_identity::CustodyRecords,
    active: &BTreeSet<DeviceId>,
    found: &SecretRecipient,
) -> Result<Option<&'a rtk_identity::DeviceCustodian>> {
    if crate::secret_audit::revoked(
        ctx.tx,
        found.principal,
        found.custodian_key,
        found.statement_key,
    )? {
        return Ok(None);
    }
    let Some(stated) = records
        .custodians
        .get(&found.device)
        .filter(|stated| active.contains(&found.device) && states(stated, found))
    else {
        return Ok(None);
    };
    let key = crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        found.principal,
        found.device,
    )?;
    Ok(stated.certificate.verify(&key).ok().map(|_| stated))
}

impl Endpoint {
    /// The custodian to seal a secret for `principal` to in `space` (§7.11): the strongest its KT
    /// entry publishes for one of its devices there, other than this device, and that device signed
    /// for. `not-admitted` for a principal without a device in the space, `unsupported-for-recipient`
    /// for one without a published custodian, `policy-input-stale` without a proof at a fresh head, or
    /// where the principal's identity journal as read here holds no statement of the device that says
    /// the same.
    pub async fn secret_recipient(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        source: Option<&KtSource>,
    ) -> Result<SecretRecipient> {
        self.secret_recipient_on(space, principal, None, source)
            .await
    }

    /// Resolve an explicit device through the same roster, log and journal checks.
    pub async fn secret_recipient_on(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        device: Option<DeviceId>,
        source: Option<&KtSource>,
    ) -> Result<SecretRecipient> {
        self.resolve_recipient(Some(space), principal, device, source)
            .await
    }

    pub(crate) async fn resolve_recipient(
        &self,
        space: Option<SpaceId>,
        principal: PrincipalId,
        device: Option<DeviceId>,
        source: Option<&KtSource>,
    ) -> Result<SecretRecipient> {
        self.run(move |ctx| crate::probation::require_no_stranger(ctx, principal))
            .await?;
        if let Some(space) = space
            && !self.space_info(space).await?.members.contains(&principal)
        {
            return Err(Outcome::NotAdmitted.into());
        }
        self.run(move |ctx| require_recipient(ctx, principal))
            .await?;
        let entry = self.proven_kt_entry(principal, source).await?;
        let published = custodians(&entry);
        let mut found = self
            .run(move |ctx| {
                let here = ctx.inner.device;
                let roster = space
                    .map(|space| crate::space::roster(ctx, space))
                    .transpose()?;
                let mut there = published
                    .into_iter()
                    .filter(|found| {
                        device.is_none_or(|id| id == found.device)
                            && found.device != here
                            && roster.as_ref().is_none_or(|roster| {
                                roster.iter().any(|member| {
                                    member.device == found.device && member.principal == principal
                                })
                            })
                    })
                    .peekable();
                if there.peek().is_none() {
                    return Err(Outcome::UnsupportedForRecipient.into());
                }
                let minimum = match space {
                    Some(space) => {
                        let record = crate::space::load(ctx.tx, space)?;
                        record.policy.policy.min_s2_enforcement
                    }
                    None => None,
                };
                let (records, active) = crate::identity_journal::custody(ctx, principal)?;
                let mut refused = None;
                for found in there {
                    // Its own endpoint refuses there too. Nothing is sealed to it for that (§6.15).
                    if let Err(outcome) = crate::receive::verdict(crate::handoff::check_minimum(
                        ctx,
                        minimum,
                        principal,
                        found.device,
                    ))? {
                        refused = Some(outcome);
                        continue;
                    }
                    if certified(ctx, &records, &active, &found)?.is_some() {
                        return Ok(found);
                    }
                }
                Err(refused.unwrap_or(Outcome::PolicyInputStale).into())
            })
            .await?;
        let device = found.device;
        let declared = self
            .run(move |ctx| {
                crate::posture::current(ctx.tx, &ctx.inner.trust, (principal, device), ctx.now)
            })
            .await?;
        if let Some(posture) = declared {
            found.enforcement = posture.declaration.enforcement;
        }
        Ok(found)
    }

    /// The statement key `principal`'s KT entry publishes for `custodian`: what a relay, a
    /// reservation or a use-ledger entry of that custodian verifies under. A policy signed before
    /// the custodian rotated its key goes on naming the earlier one (§4.5).
    pub async fn custodian_statement_key(
        &self,
        principal: PrincipalId,
        custodian: X25519Public,
        source: Option<&KtSource>,
    ) -> Result<VerifyingKey> {
        let entry = self.proven_kt_entry(principal, source).await?;
        self.run(move |ctx| {
            let (records, active) = crate::identity_journal::custody(ctx, principal)?;
            for found in custodians(&entry) {
                let Some(stated) = certified(ctx, &records, &active, &found)? else {
                    continue;
                };
                let predecessor = stated.earlier.contains(&custodian)
                    && entry.attributes.iter().any(|attribute| {
                        let KtAttribute::CustodianConformance {
                            custodian_key,
                            statement_key,
                            earlier,
                            ..
                        } = attribute
                        else {
                            return false;
                        };
                        *custodian_key == found.custodian_key
                            && *statement_key == found.statement_key
                            && earlier.contains(&custodian)
                    });
                if (found.custodian_key == custodian || predecessor)
                    && !crate::secret_audit::revoked(
                        ctx.tx,
                        principal,
                        custodian,
                        found.statement_key,
                    )?
                {
                    return Ok(found.statement_key);
                }
            }
            Err(Outcome::PolicyInputStale.into())
        })
        .await
    }

    /// State that `root` signs the policies of the secret this principal makes from `nonce`, and
    /// that its generation `generation` goes out with what this device knows of the space now.
    pub async fn sign_secret_authority(
        &self,
        nonce: [u8; 32],
        generation: Generation,
        space: SpaceId,
        origin: rtk_proto::IngestOrigin,
        root: [u8; 32],
    ) -> Result<Signed<SecretAuthority>> {
        self.sign_onward_authority(nonce, generation, space, origin, root, None)
            .await
    }

    /// Bind the policy's onward permission and final S1 devices to the creator's statement.
    pub async fn sign_onward_authority(
        &self,
        nonce: [u8; 32],
        generation: Generation,
        space: SpaceId,
        origin: rtk_proto::IngestOrigin,
        root: [u8; 32],
        onward: Option<Vec<DeviceId>>,
    ) -> Result<Signed<SecretAuthority>> {
        self.run(move |ctx| {
            let mut authority = SecretAuthority {
                forward_signature: None,
                onward,
                creator: ctx.principal()?,
                device: ctx.inner.device,
                nonce,
                generation,
                after: crate::space::load(ctx.tx, space)?.cursor,
                space,
                origin,
                root,
            };
            let keys = ctx.inner.keys();
            let key = keys.signing();
            if authority.onward.as_ref().is_some_and(|ids| !ids.is_empty()) {
                authority.forward_signature =
                    Some(Signed::sign(authority.for_delivery()?, key)?.signature);
            }
            Ok(Signed::sign(authority, key)?)
        })
        .await
    }

    /// Check a creator's statement against the device keys its KT entry lists now (§7.11 S1:
    /// "verify the creator's policy signature"). A device the creator removed since vouches for
    /// nothing, and what it created stops with it (§4.7).
    pub async fn check_secret_authority(
        &self,
        signed: &Signed<SecretAuthority>,
        source: Option<&KtSource>,
    ) -> Result<()> {
        let stated = &signed.statement;
        let entry = self.proven_kt_entry(stated.creator, source).await?;
        let device = entry
            .devices
            .iter()
            .find(|listed| listed.device == stated.device)
            .ok_or(SdkError::Outcome(Outcome::SignatureInvalid))?;
        signed.verify(&device.device_key)?;
        let (maker, key) = ((stated.creator, stated.device), device.device_key);
        self.run(move |ctx| crate::secret_proof::verified_maker(ctx, maker, key))
            .await
    }

    /// The secrets sealed to this device's custodian that were not handed over yet, in the order
    /// they were sequenced.
    pub async fn received_secrets(&self) -> Result<Vec<crate::GivenSecret>> {
        let (waiting, receipts) = self
            .run(|ctx| {
                let mut waiting = Vec::new();
                let mut receipts = Vec::new();
                let pending = crate::secret_delivery::outstanding(ctx)?;
                for (key, message) in ctx.tx.scan::<MessageRef>(RECEIVED, &[])? {
                    let Some(given) = crate::secret_standing::delivery_in(ctx, message)? else {
                        ctx.tx.delete(RECEIVED, &key)?;
                        continue;
                    };
                    let gift = given.gift;
                    let slot = rtk_codec::to_vec(&(gift.handle, gift.generation))?;
                    let taken = ctx.tx.get::<MessageRef>(TAKEN, &slot)?;
                    let carried = crate::secret_proof::is_carried(&gift)?;
                    if carried && taken.is_some_and(|held| held != message) {
                        // Another carrier brought the same gift. Its copy adds nothing to the one
                        // in custody. Only the maker's word that it brings counts.
                        ctx.tx.delete(RECEIVED, &key)?;
                    } else if taken == Some(message) {
                        // Acceptance survived a crash or a failed enqueue. Never
                        // ask custody to accept this message a second time.
                        if gift.expires <= ctx.now {
                            ctx.tx.delete(RECEIVED, &key)?;
                        } else {
                            receipts.push(message);
                        }
                    } else if !pending
                        .iter()
                        .any(|(asked, of)| *asked == message || carried && *of == gift)
                    {
                        waiting.push(given);
                    }
                }
                Ok((waiting, receipts))
            })
            .await?;
        for message in receipts {
            if let Err(error) = self.acknowledge_secret_delivery(message).await {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Delivery,
                    "secret receipt waits",
                    space = message.space,
                    seq = message.seq,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
        Ok(waiting)
    }

    /// The carried gift of `handle` that lies here and waits for its maker's word before the
    /// custodian can take it in.
    pub async fn secret_awaiting_maker(
        &self,
        handle: rtk_types::SecretHandleId,
    ) -> Result<Option<crate::SecretGift>> {
        self.run(move |ctx| {
            for (_, message) in ctx.tx.scan::<MessageRef>(RECEIVED, &[])? {
                if let Some(given) = crate::secret_standing::delivery_in(ctx, message)?
                    && given.gift.handle == handle
                    && crate::secret_proof::is_carried(&given.gift)?
                    && !crate::secret_proof::vouched(ctx, &given)?
                {
                    return Ok(Some(given.gift));
                }
            }
            Ok(None)
        })
        .await
    }

    /// The whole sealed payload of `message`, which every member holds: what a member that keeps
    /// to no rule could post again.
    #[cfg(feature = "test-support")]
    pub async fn sealed_secret(&self, message: MessageRef) -> Result<SecretPayload> {
        self.run(move |ctx| {
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            match crate::receive::held_body(ctx.tx, &held)?.payload {
                Payload::Secret(payload) => Ok(payload),
                _ => Err(Outcome::NotVisible.into()),
            }
        })
        .await
    }

    /// Refuse unless every one of `recipients` still stands by the yes it gave to `secret`, as this
    /// device holds it now. It asks nobody: what is about to seal calls it after everything that
    /// waited, since the mechanism, a device's key or the answer's age may have ended meanwhile.
    pub async fn secret_consents_stand(
        &self,
        space: SpaceId,
        recipients: Vec<(PrincipalId, DeviceId)>,
        secret: OfferedSecret,
    ) -> Result<()> {
        let offered = secret.digest()?;
        self.run(move |ctx| {
            for (principal, device) in recipients {
                let held = standing(ctx, space, device, &offered, principal, &secret)?
                    .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                if let Some(refusal) = held.refusal {
                    return Err(refusal.into());
                }
            }
            Ok(())
        })
        .await
    }

    /// Refuse the secret `message` gave unless this principal takes from its creator one that
    /// allows `uses` (§12.9): the policy the custodian takes in decides, not what the handle says
    /// of it.
    pub async fn secret_consented(
        &self,
        message: MessageRef,
        uses: Vec<(String, UseClass)>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let given = crate::secret_standing::delivery_in(ctx, message)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let record = crate::space::load(ctx.tx, message.space)?;
            crate::handoff::check_secret_constraints(ctx, &record, &uses)?;
            // The carrier's membership does not imply that the creator and
            // recipient share a space. Check actual common membership.
            let creator = given.gift.creator;
            let mut shared = message.space == given.gift.space;
            if !shared {
                crate::secret_proof::check_delivery(ctx, &given)?;
                for space in crate::space::all(ctx.tx)?
                    .into_iter()
                    .filter(SpaceRecord::is_operational)
                {
                    if crate::space::roster(ctx, space.space)?
                        .iter()
                        .any(|m| m.principal == creator)
                    {
                        shared = true;
                        break;
                    }
                }
            }
            let held = crate::receive::held(ctx.tx, message)?;
            let sender = held.sender;
            let relay = sender != creator
                || (given.gift.space == message.space
                    && crate::secret_standing::gift_in(ctx, message)?.is_none());
            if consents(
                ctx,
                &record,
                Delivery {
                    message,
                    thread: Some(held.header.statement.thread),
                    sender,
                    creator,
                    sealed: true,
                    shared,
                    relay,
                },
                &uses,
            )? {
                let key = permission(
                    message.space,
                    sender,
                    creator,
                    given.gift.handle,
                    given.gift.generation,
                    &uses,
                )?;
                permitted(ctx, &key, message)?;
            }
            Ok(())
        })
        .await
    }

    /// Only a custodian acceptance occupies the slot permanently. An
    /// offer reservation still protects the handover while it is pending.
    pub async fn secret_accepted(&self, given: crate::GivenSecret) -> Result<()> {
        let gift = given.gift;
        let message = given.message;
        self.run(move |ctx| {
            ctx.tx.put(
                TAKEN,
                &rtk_codec::to_vec(&(gift.handle, gift.generation))?,
                &message,
            )
        })
        .await?;
        self.acknowledge_secret_delivery(message).await
    }

    /// Record that the custodian took `message`'s secret, or definitely refused it.
    pub async fn secret_handed_over(&self, message: MessageRef) -> Result<()> {
        self.run(move |ctx| {
            crate::secret_delivery::finish(ctx, message)?;
            ctx.tx
                .delete(RECEIVED, &seq_key(message.space, message.seq))
        })
        .await
    }
}

impl BrokerClient {
    /// What each of `recipients`' devices in `space` answers to `secret` from this principal: the
    /// answers held where they are younger than `consent-freshness`, else fresh ones, awaited for
    /// `wait`. A device that does not answer is `policy-input-stale`.
    pub async fn secret_consents(
        &self,
        space: SpaceId,
        recipients: Vec<(PrincipalId, DeviceId)>,
        secret: OfferedSecret,
        wait: Duration,
    ) -> Result<Vec<SecretConsent>> {
        self.secret_consents_with_space(space, recipients, secret, wait)
            .await
            .map(|(_, answers)| answers)
    }

    /// Return the actual conversation holding the answers for a final check
    /// before sealing. A carried gift uses the direct conversation.
    pub async fn secret_consents_with_space(
        &self,
        space: SpaceId,
        recipients: Vec<(PrincipalId, DeviceId)>,
        secret: OfferedSecret,
        wait: Duration,
    ) -> Result<(SpaceId, Vec<SecretConsent>)> {
        if !secret.well_formed() {
            return Err(Outcome::Malformed.into());
        }
        let endpoint = &self.endpoint;
        let space = if let Some(origin) = secret.carried_from {
            let [(peer, _)] = recipients.as_slice() else {
                return Err(Outcome::UnsupportedForRecipient.into());
            };
            if origin != rtk_proto::secret_scope(secret.handle, secret.generation)? {
                return Err(Outcome::PolicyDenied.into());
            }
            endpoint
                .direct_space(*peer)
                .await?
                .ok_or(Outcome::UnsupportedForRecipient)?
        } else {
            space
        };
        let mut changes = endpoint.changes();
        let deadline = tokio::time::Instant::now() + wait;
        let offered = secret.digest()?;
        let mut asked = false;
        loop {
            let devices = recipients.clone();
            let intent = secret.clone();
            let held = endpoint
                .run(move |ctx| {
                    devices
                        .into_iter()
                        .map(|(principal, device)| {
                            Ok((
                                principal,
                                standing(ctx, space, device, &offered, principal, &intent)?,
                            ))
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .await?;
            let missing: BTreeSet<_> = held
                .iter()
                .filter(|(_, answer)| answer.is_none())
                .map(|(principal, _)| *principal)
                .collect();
            if missing.is_empty() {
                return Ok((
                    space,
                    held.into_iter().filter_map(|(_, answer)| answer).collect(),
                ));
            }
            if !asked {
                asked = true;
                let secret = secret.clone();
                let sent = endpoint
                    .run_changed(move |ctx| {
                        let record = crate::space::load(ctx.tx, space)?;
                        let offer = Offer {
                            to: missing,
                            secret,
                        };
                        let compose = control(&record, OFFER_CONTROL, &offer)?;
                        crate::outbox::queue(ctx, compose)
                    })
                    .await?;
                self.wait_accepted(sent, wait).await?;
                continue;
            }
            if tokio::time::timeout_at(deadline, changes.changed())
                .await
                .is_err()
            {
                return Err(Outcome::PolicyInputStale.into());
            }
        }
    }
}
