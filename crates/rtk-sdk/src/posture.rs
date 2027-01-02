//! Authenticated deployment declarations and F1 template floors (§6.15, §12.1).
//! The org's deployment/classifier service signs these facts. They are declarations, not a
//! substitute for that service proving the platform construction it names. What the org's
//! identity authority signs itself, and from what, is in [`crate::declaration`].
use crate::declaration::IssuedPosture;
use crate::endpoint::{Ctx, Endpoint};
use crate::store::Tx;
use crate::trust::SignedBy;
use crate::{Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_policy::{MemberDeclaration, Right, TemplatePolicy};
use rtk_proto::{KeyMaterial, Signed, Statement};
use rtk_types::{ControllerSeparation, DeviceId, Generation, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const POSTURE: &str = "member-posture";
/// The provenance of one controller key, bound to the credential's actual controller set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerLocation {
    /// Public key only.
    pub key: KeyMaterial,
    /// Deployment separation.
    pub separation: ControllerSeparation,
    /// Whether the key is generated/imported on the agent host.
    pub on_agent_host: bool,
}
/// A scoped, expiring declaration from the org's deployment authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberPosture {
    /// Principal whose device is classified.
    pub principal: PrincipalId,
    /// Exact device; another device cannot borrow its class.
    pub device: DeviceId,
    /// Monotonic declaration version.
    pub generation: Generation,
    /// Observation time.
    pub at: Timestamp,
    /// Deadline for refreshing these facts.
    pub expires: Timestamp,
    /// Platform classifier output.
    pub declaration: MemberDeclaration,
    /// Controller key locations.
    pub controllers: Vec<ControllerLocation>,
    /// Set when the org's identity authority signs it; the org root signs it otherwise.
    pub issued: Option<IssuedPosture>,
}
impl Statement for MemberPosture {
    fn statement_class(&self) -> StatementClass {
        match self.issued {
            None => StatementClass::new("ratatoskr.sdk.member-posture", KeyClass::OrgRoot),
            Some(_) => crate::declaration::ISSUED,
        }
    }
}
/// A posture another member presents for `device` of `principal`, both in the group, checked at
/// the sequenced time `at`: signed by a root of the principal's org and unexpired then. Every
/// member decides alike from it, where a posture looked up in its own store would depend on what
/// that member happened to record.
///
/// Members learn of a root rotation at different times, so the root it was signed under before
/// counts too; whoever acts on the conferral checks the posture it holds under the live root. A
/// signature by no root this endpoint knows is refused, and it may be this endpoint that is wrong:
/// it says so ([`Ctx::unjudged`]).
pub(crate) fn presented(
    ctx: &Ctx<'_>,
    value: &Signed<MemberPosture>,
    (principal, device): (PrincipalId, DeviceId),
    at: Timestamp,
) -> Result<MemberPosture> {
    let posture = &value.statement;
    if (posture.principal, posture.device) != (principal, device)
        || posture.at > at.saturating_add(crate::governance::CLOCK_SKEW)
        || at >= posture.expires
        || !crate::declaration::bases_match(posture)
    {
        return Err(Outcome::SeparationRequired.into());
    }
    let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::NotAdmitted)?;
    let org = facts.credential.statement.org;
    let by = crate::declaration::behind(ctx.tx, &ctx.inner.trust, org, value)?;
    if matches!(by, SignedBy::Replaced | SignedBy::Unknown) {
        ctx.unjudged.set(true);
        return Err(Outcome::SeparationRequired.into());
    }
    Ok(posture.clone())
}
/// The row for `device` of `principal`. Two principals can have one device number (§4.1), and the
/// second has a row of its own, so neither speaks for the other.
fn row(tx: &Tx<'_>, principal: PrincipalId, device: DeviceId) -> Result<DeviceId> {
    Ok(
        match tx.get::<Signed<MemberPosture>>(POSTURE, device.as_bytes())? {
            Some(held) if held.statement.principal != principal => {
                rtk_proto::qualified_device(principal, device)
            }
            _ => device,
        },
    )
}
/// The declaration held for a device, whatever its age: its reader judges that.
pub(crate) fn held(
    tx: &Tx<'_>,
    (principal, device): (PrincipalId, DeviceId),
) -> Result<Option<Signed<MemberPosture>>> {
    tx.get(POSTURE, row(tx, principal, device)?.as_bytes())
}
/// The posture this device stores for a device, and which root of its org stands behind it.
fn stored(
    tx: &Tx<'_>,
    trust: &crate::TrustAnchors,
    (principal, device): (PrincipalId, DeviceId),
) -> Result<Option<(Signed<MemberPosture>, SignedBy)>> {
    let Some(value) = held(tx, (principal, device))? else {
        return Ok(None);
    };
    let facts = crate::facts::load(tx, value.statement.principal)?
        .ok_or_else(|| crate::store::corrupt("member posture signer"))?;
    let org = facts.credential.statement.org;
    let by = crate::declaration::behind(tx, trust, org, &value)?;
    if by == SignedBy::Unknown {
        // The administrator took this org off the list of partners, and its root went with it
        // (§18.1). What it said of its people counts no more, and what is kept of it is no damage.
        if !crate::trust::pins(tx, trust, org)? {
            return Ok(None);
        }
        return Err(crate::store::corrupt("member posture"));
    }
    if (value.statement.principal, value.statement.device) != (principal, device) {
        return Err(crate::store::corrupt("member posture device"));
    }
    Ok(Some((value, by)))
}
/// The posture of `device` that counts now, as the org signed it: unexpired, and under its live
/// root, which has to sign it anew after a rotation or a replacement.
pub(crate) fn signed(
    tx: &Tx<'_>,
    trust: &crate::TrustAnchors,
    of: (PrincipalId, DeviceId),
    now: Timestamp,
) -> Result<Option<Signed<MemberPosture>>> {
    Ok(stored(tx, trust, of)?
        .filter(|(value, by)| {
            // One signed later than `now` renewed what was in force then: none is recorded early.
            *by == SignedBy::Live && now < value.statement.expires
        })
        .map(|(value, _)| value))
}
/// What is known of `device` now: what its org declared, with the classes the device published
/// itself where the org's identity authority speaks for the rest (§12.6).
pub(crate) fn current(
    tx: &Tx<'_>,
    trust: &crate::TrustAnchors,
    of: (PrincipalId, DeviceId),
    now: Timestamp,
) -> Result<Option<MemberPosture>> {
    let Some(mut posture) = declared(tx, trust, of, now)? else {
        return Ok(None);
    };
    if let Some(issued) = &posture.issued
        && let Ok(key) =
            crate::receive::verdict(crate::facts::device_key(tx, now, trust, of.0, of.1))?
    {
        posture.declaration =
            crate::declaration::with_stated(posture.declaration, issued, of.1, &key);
    }
    Ok(Some(posture))
}
/// [`current`], and no confinement that `principal`'s own device has already taken back: its own
/// journal says so before the org's next posture does (§12.6).
pub(crate) fn enforced(
    ctx: &crate::endpoint::Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<Option<MemberPosture>> {
    let Some(mut posture) = current(ctx.tx, &ctx.inner.trust, (principal, device), ctx.now)? else {
        return Ok(None);
    };
    if posture.declaration.enforcement == rtk_types::EnforcementClass::X2
        && principal == ctx.principal()?
        && let Some(stated) = crate::identity_journal::custody(ctx, principal)?
            .0
            .latest(device)
            .and_then(|standing| standing.classes.as_ref())
        && stated.statement.enforcement < posture.declaration.enforcement
    {
        posture.declaration.enforcement = stated.statement.enforcement;
        posture.declaration.unmediated_paths = stated.statement.unmediated_paths.clone();
    }
    Ok(Some(posture))
}
/// What the org itself declared of `device`, as it was signed.
pub(crate) fn declared(
    tx: &Tx<'_>,
    trust: &crate::TrustAnchors,
    of: (PrincipalId, DeviceId),
    now: Timestamp,
) -> Result<Option<MemberPosture>> {
    Ok(signed(tx, trust, of, now)?.map(|value| value.statement))
}
/// Whether the principal has the controller keys `floor` asks for, counted from its credential: for
/// a space without separation, where nobody has to declare a posture.
pub(crate) fn enough_keys(
    floor: &rtk_policy::TemplateFloor,
    facts: &crate::facts::PrincipalFacts,
) -> Result<()> {
    let set = &facts.credential.statement.controller_set;
    if set.as_ref().map_or(0, |set| set.keys().len()) < usize::from(floor.min_controller_keys) {
        return Err(Outcome::SeparationRequired.into());
    }
    Ok(())
}
pub(crate) fn floor(
    tx: &Tx<'_>,
    now: Timestamp,
    trust: &crate::TrustAnchors,
    policy: &TemplatePolicy,
    principal: PrincipalId,
    device: DeviceId,
    rights: &BTreeSet<Right>,
) -> Result<()> {
    if !rights.iter().any(|right| {
        policy
            .floor
            .rights
            .iter()
            .any(|floor| right.covers(floor) || floor.covers(right))
    }) {
        return Ok(());
    }
    let facts =
        crate::facts::load(tx, principal)?.ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    if policy.floor.without_separation() {
        // The weakest class is enough here, and that is what an absent declaration stands for.
        return enough_keys(&policy.floor, &facts);
    }
    // A root this endpoint learned of before the org's new posture leaves it without one for a
    // while. That is no word against the device: whatever needs the posture waits for it.
    let posture = current(tx, trust, (principal, device), now)?.ok_or(
        match stored(tx, trust, (principal, device))? {
            Some((_, SignedBy::Earlier | SignedBy::Replaced)) => Outcome::PolicyInputStale,
            _ => Outcome::SeparationRequired,
        },
    )?;
    let set = crate::declaration::set_of(tx, &facts, &posture)?
        .ok_or(SdkError::Outcome(Outcome::SeparationRequired))?;
    if posture.principal != principal
        || posture.controllers.len() != set.keys().len()
        || posture
            .controllers
            .iter()
            .any(|c| !set.keys().contains(&c.key))
    {
        return Err(Outcome::SeparationRequired.into());
    }
    let keys: Vec<_> = posture
        .controllers
        .iter()
        .map(|p| rtk_identity::ControllerKeyInfo {
            key: p.key.clone(),
            separation: p.separation,
            on_agent_host: p.on_agent_host,
        })
        .collect();
    let separation = rtk_identity::check_template_floor(&keys, set.use_threshold())
        .map_err(|_| SdkError::Outcome(Outcome::SeparationRequired))?;
    if keys.len() < usize::from(policy.floor.min_controller_keys)
        || separation > policy.floor.max_separation
    {
        return Err(Outcome::SeparationRequired.into());
    }
    Ok(())
}
/// Check a posture and keep it: classifier and deployment facts authenticated by the principal's
/// pinned org root.
pub(crate) fn keep(ctx: &Ctx<'_>, signed: Signed<MemberPosture>) -> Result<()> {
    let value = &signed.statement;
    let facts = crate::facts::load(ctx.tx, value.principal)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    crate::declaration::verify(
        &signed,
        &crate::trust::root(ctx, facts.credential.statement.org)?,
    )?;
    crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        value.principal,
        value.device,
    )?;
    if value.at.is_ahead_of(ctx.now)
        || value.expires <= ctx.now
        || value.expires <= value.at
        || value.controllers.len() > 64
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let declared: BTreeSet<_> = value
        .controllers
        .iter()
        .map(|c| c.key.id())
        .collect::<std::result::Result<_, _>>()?;
    let set = crate::declaration::set_of(ctx.tx, &facts, value)?;
    let actual: BTreeSet<_> = set
        .as_ref()
        .map(|s| s.keys())
        .unwrap_or(&[])
        .iter()
        .map(KeyMaterial::id)
        .collect::<std::result::Result<_, _>>()?;
    if declared != actual || declared.len() != value.controllers.len() {
        return Err(Outcome::PolicyDenied.into());
    }
    let keys: Vec<_> = value
        .controllers
        .iter()
        .map(|c| rtk_identity::ControllerKeyInfo {
            key: c.key.clone(),
            separation: c.separation,
            on_agent_host: c.on_agent_host,
        })
        .collect();
    let threshold = set.as_ref().map_or(0, |s| s.use_threshold());
    let class =
        rtk_identity::controller_set_class(&keys, threshold).unwrap_or(ControllerSeparation::Cc3);
    if class != value.declaration.controller_separation
        || value
            .controllers
            .iter()
            .any(|c| c.on_agent_host && c.separation != ControllerSeparation::Cc3)
        || !crate::declaration::bases_match(value)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let of = (value.principal, value.device);
    current(ctx.tx, &ctx.inner.trust, of, ctx.now)?;
    crate::declaration::may_replace(ctx, value)?;
    if let Some(old) = held(ctx.tx, of)?
        && old != signed
        && old.statement.generation >= value.generation
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    crate::trust::keep_under(ctx, facts.credential.statement.org)?;
    ctx.tx
        .put(POSTURE, row(ctx.tx, of.0, of.1)?.as_bytes(), &signed)
}
/// [`keep`] a posture declaration, and take up what waited for it.
pub(crate) fn record(ctx: &mut Ctx<'_>, signed: Signed<MemberPosture>) -> Result<()> {
    keep(ctx, signed)?;
    ctx.next_generation()?;
    crate::receive::retry_waiting(ctx)
}
impl Endpoint {
    /// Record classifier/deployment facts authenticated by the principal's pinned org root.
    /// An absent or expired declaration never grants a stronger enforcement class.
    pub async fn record_posture(&self, signed: Signed<MemberPosture>) -> Result<()> {
        self.run_changed(move |ctx| record(ctx, signed)).await
    }
    /// Current signed declaration for an exact known device.
    pub async fn posture(&self, device: DeviceId) -> Result<Option<Signed<MemberPosture>>> {
        self.run(move |ctx| {
            let own = device == ctx.inner.device;
            let principal = if own {
                Some(ctx.principal()?)
            } else {
                crate::facts::principal_of(ctx.tx, device)?
            };
            let Some(principal) = principal else {
                return Ok(None);
            };
            current(ctx.tx, &ctx.inner.trust, (principal, device), ctx.now)?;
            held(ctx.tx, (principal, device))
        })
        .await
    }
}
