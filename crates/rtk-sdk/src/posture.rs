//! Authenticated deployment declarations and F1 template floors (§6.15, §12.1).
//! The org's deployment/classifier service signs these facts. They are declarations, not a
//! substitute for that service proving the platform construction it names. What the org's
//! identity authority signs itself, and from what, is in [`crate::declaration`].
use crate::declaration::IssuedPosture;
use crate::endpoint::Ctx;
use crate::endpoint::Endpoint;
use crate::store::Tx;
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
/// The org-signed posture this device stores for `device`, as recorded.
pub(crate) fn signed(tx: &Tx<'_>, device: DeviceId) -> Result<Option<Signed<MemberPosture>>> {
    tx.get(POSTURE, device.as_bytes())
}
/// A posture another member presents for `device`, checked at the sequenced time `at`: signed
/// for the org of its principal and current then. Every member decides alike from it, where
/// a posture looked up in its own store would depend on what that member happened to record.
pub(crate) fn presented(
    tx: &Tx<'_>,
    trust: &crate::TrustAnchors,
    value: &Signed<MemberPosture>,
    device: DeviceId,
    at: Timestamp,
) -> Result<MemberPosture> {
    let facts = crate::facts::load(tx, value.statement.principal)?.ok_or(Outcome::NotAdmitted)?;
    let root = crate::trust::root_in(tx, trust, facts.credential.statement.org)
        .map_err(|_| SdkError::Outcome(Outcome::NotAdmitted))?;
    crate::declaration::verify(value, &root)
        .map_err(|_| SdkError::Outcome(Outcome::SeparationRequired))?;
    let posture = &value.statement;
    if posture.device != device
        || posture.at > at
        || at >= posture.expires
        || !crate::declaration::bases_match(posture)
    {
        return Err(Outcome::SeparationRequired.into());
    }
    Ok(posture.clone())
}
/// What is known of `device` now: what its org declared, with the classes the device published
/// itself where the org's identity authority speaks for the rest (§12.6).
pub(crate) fn current(
    tx: &Tx<'_>,
    trust: &crate::TrustAnchors,
    device: DeviceId,
    now: Timestamp,
) -> Result<Option<MemberPosture>> {
    let Some(mut posture) = declared(tx, trust, device, now)? else {
        return Ok(None);
    };
    if let Some(issued) = &posture.issued
        && let Ok(key) = crate::receive::verdict(crate::facts::device_key(
            tx,
            now,
            trust,
            posture.principal,
            device,
        ))?
    {
        posture.declaration =
            crate::declaration::with_stated(posture.declaration, issued, device, &key);
    }
    Ok(Some(posture))
}
/// What the org itself declared of `device`, as it was signed.
pub(crate) fn declared(
    tx: &Tx<'_>,
    trust: &crate::TrustAnchors,
    device: DeviceId,
    now: Timestamp,
) -> Result<Option<MemberPosture>> {
    let value: Option<Signed<MemberPosture>> = tx.get(POSTURE, device.as_bytes())?;
    if let Some(value) = &value {
        let facts = crate::facts::load(tx, value.statement.principal)?
            .ok_or_else(|| crate::store::corrupt("member posture signer"))?;
        let root = crate::trust::root_in(tx, trust, facts.credential.statement.org)
            .map_err(|_| crate::store::corrupt("member posture root"))?;
        crate::declaration::verify(value, &root)
            .map_err(|_| crate::store::corrupt("member posture"))?;
        if value.statement.device != device {
            return Err(crate::store::corrupt("member posture device"));
        }
    }
    Ok(value
        .map(|s| s.statement)
        .filter(|p| p.at <= now && now < p.expires))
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
    let posture =
        current(tx, trust, device, now)?.ok_or(SdkError::Outcome(Outcome::SeparationRequired))?;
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
/// Check and record a posture declaration in the caller's transaction.
pub(crate) fn record(ctx: &mut Ctx<'_>, signed: Signed<MemberPosture>) -> Result<()> {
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
    if value.at > ctx.now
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
    current(ctx.tx, &ctx.inner.trust, value.device, ctx.now)?;
    crate::declaration::may_replace(ctx, value)?;
    if let Some(old) = ctx
        .tx
        .get::<Signed<MemberPosture>>(POSTURE, value.device.as_bytes())?
        && old != signed
        && old.statement.generation >= value.generation
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    ctx.tx.put(POSTURE, value.device.as_bytes(), &signed)?;
    ctx.next_generation()?;
    crate::receive::retry_waiting(ctx)
}
/// The declaration held for `device`, whatever its age: its reader judges that.
pub(crate) fn held(ctx: &Ctx<'_>, device: DeviceId) -> Result<Option<Signed<MemberPosture>>> {
    ctx.tx.get(POSTURE, device.as_bytes())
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
            current(ctx.tx, &ctx.inner.trust, device, ctx.now)?;
            ctx.tx.get(POSTURE, device.as_bytes())
        })
        .await
    }
}
