//! Who may be sent a secret, and what a sealer knows of them before it seals (PRD §7.11 "relay"
//! and "import from another device", §12.9 "Secrets sent to me", §7.6).
//!
//! A sealer reads two things about a recipient. Its custodian key, statement key and class come
//! from its principal's KT entry, proven at a fresh witnessed head. What it accepts comes from its
//! own endpoint, which alone holds its consent manifest: the sealer offers the uses the secret
//! allows in a sealed control message, and the recipient's endpoint answers whether it would take
//! such a secret from this sender, with the enforcement class its agents run at. The answer names
//! no rule. It stands for `consent-freshness`, and without a current one nothing is sealed.
//! The recipient's endpoint applies its manifest again when the secret arrives.
use crate::endpoint::Ctx;
use crate::space::SpaceRecord;
use crate::store::{kind, seq_key};
use crate::{BrokerClient, Compose, Endpoint, KtSource, Result, SdkError};
use rtk_crypto::{VerifyingKey, X25519Public};
use rtk_kt::{KtAttribute, KtEntry};
use rtk_proto::{
    ConsentAction, ControlPayload, Payload, SecretAuthority, SecretPayload, Signed,
    SignedAnnotation,
};
use rtk_types::{
    CustodianClass, DeviceId, DurationMs, EnforcementClass, Generation, MessageRef, MraClass,
    Outcome, PrincipalId, SecretHandleId, SpaceId, ThreadId, Timestamp, UseClass, defaults,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

pub(crate) const OFFER: &str = "rtk.secret.offer/1";
pub(crate) const ANSWER: &str = "rtk.secret.offer-answer/1";
const CONSENT: &str = "secret-consent";
const ANSWERED: &str = "secret-consent-answered";
/// Secrets sealed to this device's custodian that its driver has not handed over yet.
const RECEIVED: &str = "received-secret";
/// The secrets of others this device's custodian holds, by handle: their generation.
const HELD: &str = "held-secret";
const ENFORCEMENT: &[u8] = b"secret-enforcement";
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
    pub handle: SecretHandleId,
    pub generation: Generation,
    pub uses: Vec<(String, UseClass)>,
}
impl OfferedSecret {
    fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest("ratatoskr.secret.offered", self)?)
    }
    fn bounded(&self) -> bool {
        !self.uses.is_empty() && self.uses.len() <= MAX_USES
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
    /// The enforcement class on the answering device's path of use (§12.6).
    enforcement: EnforcementClass,
}

/// A recipient's standing answer to an offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretConsent {
    /// Why it would refuse such a secret, or nothing.
    pub refusal: Option<Outcome>,
    /// The enforcement class its agents use secrets at.
    pub enforcement: EnforcementClass,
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

/// This principal's decision on a secret from `sender` (§12.9, §25 F3): one it only carries is S1,
/// one sealed to it is S2, contained where a use is.
fn consents(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    thread: Option<ThreadId>,
    sealed_to_me: bool,
    uses: &Uses,
) -> Result<()> {
    let identity = ctx.identity()?;
    let own = sender == ctx.principal()?;
    let mut world = crate::consent::world(ctx, record, sender, thread)?;
    world.secret_class = Some(if sealed_to_me { "S2" } else { "S1" }.to_owned());
    world.secret_contained = sealed_to_me && uses.iter().any(|(_, class)| contained(*class));
    let (manifest, policy) = crate::ops::consent_config(ctx.tx)?;
    let mut policy = policy.unwrap_or_default();
    policy.own_org = policy.own_org.or(Some(identity.credential.statement.org));
    if own {
        // Another device of this principal sealing to this one is the principal's own act: only
        // its own rule against that refuses it.
        policy.contained_secret_principals.insert(sender);
    }
    let result = rtk_policy::evaluate_private_consent(
        ctx.now,
        manifest.as_ref(),
        ConsentAction::Secrets,
        &world,
        identity.credential.statement.kind,
        Some(&policy),
    );
    if result.is_allow() || own && matches!(result, rtk_policy::ConsentResult::Ask) {
        Ok(())
    } else {
        Err(Outcome::DeclinedByRecipientPolicy.into())
    }
}

/// Step 5 for a received `secret` message (§6.4): the space's constraints and this principal's
/// consent.
pub(crate) fn receive(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    thread: ThreadId,
    payload: &SecretPayload,
) -> Result<()> {
    let uses = uses(payload);
    crate::handoff::check_secret_constraints(ctx, record, &uses)?;
    let me = ctx.principal()?;
    let mut sealed_to_me = false;
    for envelope in &payload.envelopes {
        sealed_to_me |= envelope.device == ctx.inner.device
            || crate::facts::principal_of(ctx.tx, envelope.device)? == Some(me);
    }
    consents(ctx, record, sender, Some(thread), sealed_to_me, &uses)
}

/// Keep a secret sealed to this device's custodian for its driver to hand over.
pub(crate) fn hold(ctx: &Ctx<'_>, message: MessageRef, payload: &SecretPayload) -> Result<()> {
    if payload
        .envelopes
        .iter()
        .any(|envelope| envelope.device == ctx.inner.device)
    {
        ctx.tx
            .put(RECEIVED, &seq_key(message.space, message.seq), &message)?;
    }
    Ok(())
}

/// Answer `sender`'s offer, where it names this principal and still waits.
pub(crate) fn answer(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    annotation: &SignedAnnotation,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    // Whatever a member puts in an offer is no fault of this endpoint's.
    let Ok(offer) = rtk_codec::from_slice::<Offer>(bytes) else {
        return Ok(());
    };
    let at = annotation.statement.delivered_at;
    if !offer.to.contains(&ctx.principal()?)
        || !offer.secret.bounded()
        || ctx.now.saturating_since(at) > OFFER_AGE
    {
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
    // One custodian holds one share of a secret: a second would be lost there.
    let held: Option<Generation> = ctx.tx.get(HELD, offer.secret.handle.as_bytes())?;
    let refusal = if held.is_some_and(|held| held >= offer.secret.generation) {
        Some(Outcome::PolicyDenied)
    } else {
        let uses = &offer.secret.uses;
        crate::receive::verdict(
            crate::handoff::check_secret_constraints(ctx, record, uses)
                .and_then(|()| consents(ctx, record, sender, None, true, uses)),
        )?
        .err()
    };
    let answer = Answer {
        sender,
        secret,
        refusal,
        enforcement: ctx
            .tx
            .get(kind::SINGLETON, ENFORCEMENT)?
            .unwrap_or(EnforcementClass::X0),
    };
    let queued = crate::outbox::queue(ctx, control(record, ANSWER, &answer)?);
    // One this principal may not send is no answer; the offer itself stands in the space.
    if crate::receive::verdict(queued)?.is_ok() {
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
        return Ok(());
    };
    if answer.sender != ctx.principal()? {
        return Ok(());
    }
    ctx.tx.put(
        CONSENT,
        &consent_key(space, device, &answer.secret),
        &SecretConsent {
            refusal: answer.refusal,
            enforcement: answer.enforcement,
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

fn standing(
    ctx: &Ctx<'_>,
    space: SpaceId,
    device: DeviceId,
    secret: &[u8; 32],
) -> Result<Option<SecretConsent>> {
    Ok(ctx
        .tx
        .get::<SecretConsent>(CONSENT, &consent_key(space, device, secret))?
        .filter(|held| {
            held.at <= ctx.now && ctx.now.saturating_since(held.at) <= defaults::CONSENT_FRESHNESS
        }))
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
                },
            ))
        })
        .collect();
    published.sort_by_key(|(class, issued, _)| (*class, *issued));
    published.into_iter().map(|(_, _, found)| found).collect()
}

impl Endpoint {
    /// State the enforcement class this device's agents use secrets at, as its driver observed
    /// it. Until it is stated the device answers X0, which no S2 secret is sealed to.
    pub async fn state_secret_enforcement(&self, class: EnforcementClass) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(kind::SINGLETON, ENFORCEMENT, &class))
            .await
    }

    /// The custodian to seal a secret for `principal` to in `space` (§7.11): the strongest its KT
    /// entry publishes for one of its devices there, other than this device. `not-admitted` for a
    /// principal without a device in the space, `unsupported-for-recipient` for one without a
    /// published custodian, `policy-input-stale` without a proof at a fresh head.
    pub async fn secret_recipient(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        source: Option<&KtSource>,
    ) -> Result<SecretRecipient> {
        let info = self.space_info(space).await?;
        if !info.members.contains(&principal) {
            return Err(Outcome::NotAdmitted.into());
        }
        let entry = self.proven_kt_entry(principal, source).await?;
        let here = self.device();
        custodians(&entry)
            .into_iter()
            .find(|found| found.device != here && info.devices.contains(&found.device))
            .ok_or(SdkError::Outcome(Outcome::UnsupportedForRecipient))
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
        self.proven_kt_entry(principal, source)
            .await?
            .attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                KtAttribute::CustodianConformance {
                    custodian_key,
                    statement_key,
                    earlier,
                    ..
                } if custodian_key == custodian || earlier.contains(&custodian) => {
                    Some(statement_key)
                }
                _ => None,
            })
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
    }

    /// State that `root` signs the policies of the secret `authority` names, as its creator.
    pub async fn sign_secret_authority(
        &self,
        handle: SecretHandleId,
        space: SpaceId,
        origin: rtk_proto::IngestOrigin,
        root: [u8; 32],
    ) -> Result<Signed<SecretAuthority>> {
        self.run(move |ctx| {
            Ok(Signed::sign(
                SecretAuthority {
                    creator: ctx.principal()?,
                    device: ctx.inner.device,
                    handle,
                    space,
                    origin,
                    root,
                },
                ctx.inner.keys().signing(),
            )?)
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
        Ok(())
    }

    /// The secrets sealed to this device's custodian that were not handed over yet, in the order
    /// they were sequenced.
    pub async fn received_secrets(&self) -> Result<Vec<MessageRef>> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .scan::<MessageRef>(RECEIVED, &[])?
                .into_iter()
                .map(|(_, message)| message)
                .collect())
        })
        .await
    }

    /// Whether `message` is burned here: its envelope is then deleted from custody too (§7.11).
    pub async fn secret_burned(&self, message: MessageRef) -> Result<bool> {
        self.run(move |ctx| {
            Ok(crate::dispatch::retention_gate(ctx, message)? == Err(Outcome::TargetBurned))
        })
        .await
    }

    /// Record that the custodian took `message`'s secret, `held` now, or definitely refused it.
    pub async fn secret_handed_over(
        &self,
        message: MessageRef,
        held: Option<(SecretHandleId, Generation)>,
    ) -> Result<()> {
        self.run(move |ctx| {
            if let Some((handle, generation)) = held {
                ctx.tx.put(HELD, handle.as_bytes(), &generation)?;
            }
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
        if !secret.bounded() {
            return Err(Outcome::Malformed.into());
        }
        let endpoint = &self.endpoint;
        let mut changes = endpoint.changes();
        let deadline = tokio::time::Instant::now() + wait;
        let offered = secret.digest()?;
        let mut asked = false;
        loop {
            let devices = recipients.clone();
            let held = endpoint
                .run(move |ctx| {
                    devices
                        .into_iter()
                        .map(|(principal, device)| {
                            Ok((principal, standing(ctx, space, device, &offered)?))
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
                return Ok(held.into_iter().filter_map(|(_, answer)| answer).collect());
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
                        let compose = control(&record, OFFER, &offer)?;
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
