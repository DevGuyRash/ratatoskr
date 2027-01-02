//! Who may issue a space's capability tokens, and how a checker finds out (PRD §4.10, §12.1,
//! §12.3).
//!
//! Every token names its issuer. The creator's endpoint holds the space's root key. Any other
//! member device issues under a key of its own: it certifies that key once with its device key, in
//! the space's sequence, so every member knows whose word a token is, and forgets it when the
//! device leaves. Such a token is worth no more than its issuer: at every boundary the issuer must
//! hold what the token carries at that moment and, to have issued it to somebody else,
//! `grant:issue` too. Tokens from the space's root are checked as before: a sequenced grant among
//! them still needs its issuer's current rights.

use std::collections::BTreeSet;

use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_env::log::{Step, note};
use rtk_policy::{CapabilityClaims, CapabilityIssuer, CapabilityRoot, CapabilityToken, Right};
use rtk_proto::{ControlPayload, Payload, Signed};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, SpaceId, ThreadId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::keys::{SealedLocal, open_local, seal_local};
use crate::space::{ISSUER_INFO, SpaceRecord};
use crate::store::Tx;
use crate::{Compose, Result, SdkError};

/// The sealed control in which a device certifies the key it issues capabilities under.
pub(crate) const CONTROL: &str = "rtk-sdk.capability-issuer/1";
/// This device's own issuer key for a space, and its certificate, by space.
const OWN: &str = "capability-issuer";
/// Where this device accepted the certificate that counts for a device, by space and device. One that it
/// was handed with the state stands before the commit that let this device in, and has that position.
const CERTIFIED: &str = "capability-certified-at";

/// A device's statement of the key it issues a space's capabilities under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerKey {
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub root: CapabilityRoot,
}
impl rtk_proto::Statement for IssuerKey {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.capability-issuer", KeyClass::Device)
    }
}

#[derive(Serialize, Deserialize)]
struct Own {
    seed: SealedLocal,
    certificate: Signed<IssuerKey>,
}

/// The issuer of a token, established from the token's own signature.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Issuer {
    pub root: CapabilityRoot,
    /// The member device whose key signed it, or `None` for the space's root.
    pub member: Option<(PrincipalId, DeviceId)>,
}
impl Issuer {
    fn of(certificate: &IssuerKey) -> Self {
        Self {
            root: certificate.root,
            member: Some((certificate.principal, certificate.device)),
        }
    }
}

fn own(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Own>> {
    ctx.tx.get(OWN, space.as_bytes())
}

/// Open a request credential at every boundary, including passive projection.
/// Only a signed session presentation can replace the authenticated device key.
pub(crate) fn request_token(
    capability: &rtk_proto::CapabilityRef,
    device: DeviceId,
) -> Result<(Option<VerifyingKey>, CapabilityToken)> {
    let (holder, bytes) = match capability
        .presentation(device)
        .map_err(|_| Outcome::PolicyDenied)?
    {
        Some((key, token)) => (Some(key), token.0),
        None => (None, capability.0.clone()),
    };
    Ok((holder, CapabilityToken::from_bytes(bytes)?))
}

/// Which key the space's members know `token` verifies under: the space's root or a key a member
/// device certified in the sequence. A token no known issuer signed is refused.
pub(crate) fn certified(record: &SpaceRecord, token: &CapabilityToken) -> Result<Issuer> {
    let space = Issuer {
        root: record.policy.capability_root,
        member: None,
    };
    let members = record.policy.issuers.values();
    std::iter::once(space)
        .chain(members.map(|signed| Issuer::of(&signed.statement)))
        .find(|issuer| issued(token, *issuer))
        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))
}

/// [`certified`], or this device's own key while its certificate is on its way: for what this
/// device does itself, never for what the members have to agree on.
pub(crate) fn issuer(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    token: &CapabilityToken,
) -> Result<Issuer> {
    match certified(record, token) {
        Err(SdkError::Outcome(_)) => own(ctx, record.space)?
            .map(|own| Issuer::of(&own.certificate.statement))
            .filter(|issuer| issued(token, *issuer))
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied)),
        known => known,
    }
}

/// Whether the capability of `grant` stands under the key of the space itself, which no device takes along.
pub(crate) fn under_space(policy: &crate::SpacePolicy, grant: &crate::GrantIssuance) -> bool {
    let space = Issuer {
        root: policy.capability_root,
        member: None,
    };
    CapabilityToken::from_bytes(grant.capability.0.clone()).is_ok_and(|token| issued(&token, space))
}

fn issued(token: &CapabilityToken, issuer: Issuer) -> bool {
    token
        .root_hint()
        .is_none_or(|hint| issuer.root.hint() == hint)
        && token.revocation_ids(issuer.root).is_ok()
}

/// Whether whoever issued `token` stands behind `operation` of `holder` at `boundary` now (§12.1):
/// a token is worth no more than its issuer. A sequenced grant needs its issuer's current right to
/// have granted it and is bounded by the issuer's own restrictions, whichever key signed it. Any
/// other token a member issued needs the same of that member, except that nobody needs
/// `grant:issue` to authorize itself. The device that issued it must be an active device of its
/// principal as far as this endpoint knows (§4.7), which it may know before a commit removes the
/// device from the space.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_issuer(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    issuer: Issuer,
    token: &CapabilityToken,
    (holder, declared): (PrincipalId, Option<&rtk_policy::MemberDeclaration>),
    rights: &BTreeSet<Right>,
    operation: &rtk_policy::OperationRequest,
    boundary: rtk_policy::Boundary,
) -> Result<()> {
    let granted = crate::governance::issuance(record, &token.revocation_ids(issuer.root)?);
    let Some((member, device)) = granted
        .map(|grant| (grant.issuer, grant.device))
        .or(issuer.member)
    else {
        return Ok(());
    };
    let exercises = |right: &str| record.policy.exercises(member, right, ctx.now);
    let kept = granted
        .map(|grant| grant.constraints.clone())
        .unwrap_or_default();
    if ((granted.is_some() || member != holder) && !exercises("grant:issue"))
        || !rights.iter().all(|right| exercises(right.as_str()))
        || !crate::facts::is_active(ctx, member, device)?
        || !crate::authority::issuer_permits(
            ctx, record, member, &kept, operation, boundary, declared,
        )?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// What a new token carries.
pub(crate) struct Mint {
    pub holder: VerifyingKey,
    pub rights: BTreeSet<Right>,
    pub expires: Timestamp,
    /// The threads it is narrowed to; none leaves it good for the whole space.
    pub threads: BTreeSet<ThreadId>,
    pub constraints: BTreeSet<rtk_policy::Constraint>,
}

/// Mint a token under this device's issuing key for the space: the space's root on the endpoint
/// that holds it, this device's own certified key anywhere else.
pub(crate) fn mint(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    what: Mint,
) -> Result<(CapabilityToken, CapabilityRoot)> {
    let space = record.space;
    let audience = format!("space:{}", space.to_bare_string());
    let (issuer, name) = match &record.issuer {
        Some(sealed) => (open(ctx, space, sealed)?, audience.clone()),
        None => {
            let me = ctx.principal()?;
            // Its own rights: a token this device signs is worth what its principal itself holds,
            // so one that carries a right it has only through a grant would be refused by every
            // checker ([`check_issuer`]). That grant's own capability serves instead.
            for right in &what.rights {
                if !crate::authority::may(ctx, record, me, right)?
                    || !record.policy.exercises(me, right.as_str(), ctx.now)
                {
                    return Err(Outcome::PolicyDenied.into());
                }
            }
            (own_issuer(ctx, record)?, issuer_name(ctx.inner.device))
        }
    };
    require_lifetime(ctx, &what.rights, ctx.now, what.expires)?;
    let mut claims = CapabilityClaims::new(
        name,
        audience,
        what.holder.to_bytes(),
        what.rights,
        ctx.now,
        what.expires,
    );
    // The scope names the space in its typed form (`space:<SpaceId>`), as rtk-policy matches it
    // against the operation's space.
    claims.scopes = scopes(space, what.threads);
    claims.constraints = what.constraints;
    claims.authority_generation = record.policy.authority_generation();
    let token = issuer.mint(&ctx.inner.registry, ctx.now, &claims, &mut *ctx.rng)?;
    Ok((token, issuer.root()?))
}

/// Refuse a token that lives longer than this deployment lets one with its rights live (§3.9),
/// whoever issued it: a revocation reaches its holder that much later.
pub(crate) fn require_lifetime(
    ctx: &Ctx<'_>,
    rights: &BTreeSet<Right>,
    issued: Timestamp,
    expires: Timestamp,
) -> Result<()> {
    let sensitive = rtk_policy::sensitive_lifetime(&ctx.inner.registry, rights);
    let limit = ctx.bounds()?.longest_token(sensitive);
    let lifetime = expires.saturating_since(issued);
    if lifetime > limit {
        note!(
            Refused,
            Step::Policy,
            "a capability lives longer than this deployment allows",
            lifetime,
            limit,
            sensitive
        );
        return Err(Outcome::BoundViolated {
            parameter: if sensitive {
                rtk_types::Param::CapabilityTokenLifetimeSensitive
            } else {
                rtk_types::Param::CapabilityTokenLifetime
            },
        }
        .into());
    }
    Ok(())
}

/// The scopes of a token for `space`, narrowed to the named threads where there are any.
pub(crate) fn scopes(
    space: SpaceId,
    threads: impl IntoIterator<Item = ThreadId>,
) -> BTreeSet<String> {
    std::iter::once(format!("space:{space}"))
        .chain(threads.into_iter().map(|thread| format!("thread:{thread}")))
        .collect()
}

fn issuer_name(device: DeviceId) -> String {
    format!("device:{}", device.to_bare_string())
}

fn open(ctx: &Ctx<'_>, space: SpaceId, sealed: &SealedLocal) -> Result<CapabilityIssuer> {
    let seed = open_local(
        ctx.inner.keystore.as_ref(),
        sealed,
        ISSUER_INFO,
        space.as_bytes(),
    )?;
    let seed = zeroize::Zeroizing::new(crate::store::exact::<32>(&seed, "issuer seed")?);
    Ok(CapabilityIssuer::from_bytes(&seed))
}

/// This device's own issuer key for the space, made and certified the first time it is needed.
/// The certificate is queued before anything minted under it, so it is sequenced first.
fn own_issuer(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<CapabilityIssuer> {
    let space = record.space;
    let held = own(ctx, space)?;
    let me = (ctx.principal()?, ctx.inner.device);
    let sequenced = record.policy.issuer(me.0, me.1).map(|(_, signed)| signed);
    if let Some(held) = held {
        // A stay in the space that ended took the certificate with it, and somebody may have
        // certified the key as its own since: a certificate the members refused, or would refuse,
        // is given up for a new key.
        let root = held.certificate.statement.root;
        let taken = record.policy.issuers.values().any(|other| {
            (other.statement.principal, other.statement.device) != me
                && other.statement.root == root
        });
        let certifying = certifying(ctx, space)?;
        let current = match sequenced {
            Some(signed) => *signed == held.certificate,
            None => !taken && !matches!(certifying, Some(crate::outbox::EntryState::Failed(_))),
        };
        if current {
            let on_its_way = matches!(
                certifying,
                Some(
                    crate::outbox::EntryState::Queued | crate::outbox::EntryState::Prepared { .. }
                )
            );
            if sequenced.is_none() && !on_its_way {
                certify(ctx, record, &held.certificate)?;
            }
            return open(ctx, space, &held.seed);
        }
    }
    let seed = zeroize::Zeroizing::new(ctx.random::<32>());
    let issuer = CapabilityIssuer::from_bytes(&seed);
    let certificate = Signed::sign(
        IssuerKey {
            space,
            principal: ctx.principal()?,
            device: ctx.inner.device,
            root: issuer.root()?,
        },
        ctx.inner.keys().signing(),
    )?;
    let seed = seal_local(
        ctx.inner.keystore.as_ref(),
        &mut *ctx.rng,
        ISSUER_INFO,
        space.as_bytes(),
        seed.as_slice(),
    )?;
    ctx.tx.put(
        OWN,
        space.as_bytes(),
        &Own {
            seed,
            certificate: certificate.clone(),
        },
    )?;
    certify(ctx, record, &certificate)?;
    Ok(issuer)
}

/// The certificate's entry in the outbox, by space.
const CERTIFYING: &str = "capability-issuer-entry";

fn certifying(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<crate::outbox::EntryState>> {
    let id = ctx
        .tx
        .get::<crate::OutboxId>(CERTIFYING, space.as_bytes())?;
    Ok(match id {
        Some(id) => crate::outbox::load(ctx.tx, id)?.map(|entry| entry.state),
        None => None,
    })
}

fn certify(ctx: &mut Ctx<'_>, record: &SpaceRecord, certificate: &Signed<IssuerKey>) -> Result<()> {
    let id = crate::outbox::queue(
        ctx,
        Compose::new(
            record.space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body: rtk_codec::to_vec(certificate)?,
            }),
        ),
    )?;
    ctx.tx.put(CERTIFYING, record.space.as_bytes(), &id)
}

fn certified_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}
/// Where this device accepted the certificate of the key `device` issues under in `space`.
pub(crate) fn certified_at(
    tx: &Tx<'_>,
    space: SpaceId,
    policy: &crate::SpacePolicy,
    (principal, device): (PrincipalId, DeviceId),
) -> Result<Option<Seq>> {
    match policy.issuer(principal, device) {
        Some((place, _)) => tx.get(CERTIFIED, &certified_key(space, place)),
        None => Ok(None),
    }
}
/// This device was handed the certificates in `record` with the state at `commit`.
pub(crate) fn handed(tx: &Tx<'_>, record: &SpaceRecord, commit: Seq) -> Result<()> {
    tx.delete_prefix(CERTIFIED, record.space.as_bytes())?;
    for device in record.policy.issuers.keys() {
        tx.put(CERTIFIED, &certified_key(record.space, *device), &commit)?;
    }
    Ok(())
}

/// Apply a certificate from `author`, sequenced at `seq`. A device certifies one key for its stay in the
/// space.
pub(crate) fn receive(
    ctx: &Ctx<'_>,
    space: SpaceId,
    author: &crate::state_control::Author,
    seq: Seq,
    bytes: &[u8],
) -> Result<()> {
    let signed: Signed<IssuerKey> = rtk_codec::from_slice(bytes)?;
    let (principal, device) = (signed.statement.principal, signed.statement.device);
    author.made(&signed, principal, device)?;
    if signed.statement.space != space {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut record = crate::space::load(ctx.tx, space)?;
    match record.policy.issuer(principal, device) {
        Some((_, held)) if *held == signed => return Ok(()),
        Some(_) => return Err(Outcome::CasConflict.into()),
        None => {}
    }
    // One key has one issuer: a copy of another's would leave whose word a token is open.
    let root = signed.statement.root;
    if root == record.policy.capability_root
        || record
            .policy
            .issuers
            .values()
            .any(|held| held.statement.root == root)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // Somebody else can have certified a key under this device number.
    let place = if record.policy.issuers.contains_key(&device) {
        rtk_proto::qualified_device(principal, device)
    } else {
        device
    };
    record.policy.issuers.insert(place, signed);
    ctx.tx.put(CERTIFIED, &certified_key(space, place), &seq)?;
    crate::space::store(ctx.tx, &record)
}
