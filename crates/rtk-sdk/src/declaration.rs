//! What the org's identity authority declares of its members' devices, and from what (PRD §12.1,
//! §12.9, §25 F1).
//!
//! An org root may classify its members itself. Otherwise the identity authority decides the
//! controller class from what the member's devices and its own services signed into the member's
//! identity journal ([`rtk_identity::controller_custody`]) and journals its declaration there,
//! where every device of the member and every member of its spaces reads each renewal. A
//! declaration is no proof of the platform it names: each controller key's class says on whose
//! word it rests.
use crate::Result;
use crate::endpoint::{Ctx, Endpoint};
use crate::posture::{ControllerLocation, MemberPosture, held, record};
use crate::store::Tx;
use crate::trust::SignedBy;
use rtk_crypto::{KeyClass, StatementClass};
use rtk_identity::{
    CustodyBasis, DeviceClasses, IdentityAuthorityKeyCertificate, IdentityRecord, NamedDevice,
    OrgRoot,
};
use rtk_policy::MemberDeclaration;
use rtk_proto::{ControllerSet, CustodianKeyCertificate, Signed};
use rtk_types::{
    ControllerSeparation, CustodianClass, DeviceId, DurationMs, Generation, Outcome, PrincipalId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const ISSUED: StatementClass = StatementClass::new(
    "ratatoskr.sdk.member-posture.authority",
    KeyClass::IdentityAuthority,
);
/// How long an authority's declaration stands, and when it is made again unchanged. A change of
/// what it rests on replaces it at once.
const VALIDITY: DurationMs = NamedDevice::LIFETIME;
const RENEWAL: DurationMs = DurationMs::from_days(3);
/// Whether a declaration made at `at` need not be made again yet. Nobody accepts one from a day that
/// has not come, which a clock that ran ahead made.
fn stands(at: Timestamp, now: Timestamp) -> bool {
    at <= now && now < at.saturating_add(RENEWAL)
}
/// Bounds for a declaration read from an identity journal.
const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 48 * 1024,
    max_depth: 16,
    max_seq_len: 256,
};
/// What the identity authority adds to a declaration it signs itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IssuedPosture {
    /// The authority key, certified by the org root.
    pub authority: IdentityAuthorityKeyCertificate,
    /// The controller set in force when it was signed.
    pub controller_set: ControllerSet,
    /// On what the class of each key of `controllers` rests, in the same order.
    pub basis: Vec<CustodyBasis>,
    /// The classes the device publishes itself (§12.6), under its own signature. The authority
    /// cannot know them: its `declaration` names the weakest of each, and readers take these.
    pub stated: Option<Signed<DeviceClasses>>,
    /// The device's certificate of its custodian, whose class `declaration` repeats (§25 F2). It is
    /// the device's word: the authority read it and proved nothing about it.
    pub custodian: Option<Signed<CustodianKeyCertificate>>,
    /// Whose key the device's key is, signed apart for a custodian that reads no journal and takes
    /// no key on its endpoint's word (§7.11, §17.5). Omitted where there is none, which keeps the
    /// encoding declarations had before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named: Option<Signed<NamedDevice>>,
}
impl<'de> Deserialize<'de> for IssuedPosture {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use rtk_proto::compat;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            authority: IdentityAuthorityKeyCertificate,
            controller_set: ControllerSet,
            basis: Vec<CustodyBasis>,
            stated: Option<Signed<DeviceClasses>>,
            custodian: Option<Signed<CustodianKeyCertificate>>,
            #[serde(default)]
            named: compat::Newer<Option<Signed<NamedDevice>>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(Self {
            authority: fields.authority,
            controller_set: fields.controller_set,
            basis: fields.basis,
            stated: fields.stated,
            custodian: fields.custodian,
            named: fields.named.0,
        })
    }
}
/// The key of a device, and the controller keys in force it holds apart from the agents, as its
/// principal's journal has them: what a [`NamedDevice`] says of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKeys {
    pub kind: rtk_proto::PrincipalKind,
    pub key: rtk_crypto::VerifyingKey,
    pub controllers: Vec<rtk_proto::KeyMaterial>,
    /// What its person decided there with too few keys to act at once, and nobody objected to.
    pub settled: Vec<rtk_identity::SettledReveal>,
}
impl DeviceKeys {
    /// Of `device` of `principal`, or nothing where no active key of it is known here.
    fn of(
        ctx: &Ctx<'_>,
        principal: PrincipalId,
        device: DeviceId,
        set: &ControllerSet,
        active: &BTreeSet<DeviceId>,
        records: &rtk_identity::CustodyRecords,
        settled: &[rtk_identity::SettledReveal],
    ) -> Result<Option<Self>> {
        let key = crate::receive::verdict(crate::facts::device_key(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            principal,
            device,
        ))?;
        let Ok(key) = key else { return Ok(None) };
        let kind = crate::facts::load(ctx.tx, principal)?
            .ok_or(crate::SdkError::Outcome(Outcome::NotAdmitted))?
            .credential
            .statement
            .kind;
        Ok(Some(Self::from_journal(
            kind, key, device, set, active, records, settled,
        )))
    }

    /// The active device key and those controller keys the principal's
    /// verified journal says it holds apart from agents (§20.1). A device that holds none is told
    /// nothing of what was `settled`.
    pub fn from_journal(
        kind: rtk_proto::PrincipalKind,
        key: rtk_crypto::VerifyingKey,
        device: DeviceId,
        set: &ControllerSet,
        active: &BTreeSet<DeviceId>,
        records: &rtk_identity::CustodyRecords,
        settled: &[rtk_identity::SettledReveal],
    ) -> Self {
        let controllers: Vec<_> = if records.decides(device, set, active) {
            rtk_identity::controller_custody(set, device, active, records)
                .into_iter()
                .filter(|held| held.basis == CustodyBasis::OwnDevice)
                .map(|held| held.key)
                .collect()
        } else {
            Vec::new()
        };
        Self {
            kind,
            key,
            settled: if controllers.is_empty() {
                Vec::new()
            } else {
                settled.to_vec()
            },
            controllers,
        }
    }
    fn said_in(&self, named: &NamedDevice) -> bool {
        named.kind == Some(self.kind)
            && named.key == self.key
            && named.controllers == self.controllers
            && named.settled == self.settled
    }
}
impl IssuedPosture {
    /// A missing device statement leaves the member display unknown, even where policy uses a conservative default.
    pub(crate) fn device_classes(
        &self,
        device: DeviceId,
        key: &rtk_crypto::VerifyingKey,
    ) -> Option<&DeviceClasses> {
        self.stated
            .as_ref()?
            .verify(key)
            .ok()
            .filter(|classes| classes.device == device)
    }
}

/// `declaration` with the classes its device published, where they verify with `key`, the
/// device's key now. Without them it keeps the weakest.
pub(crate) fn with_stated(
    mut declaration: MemberDeclaration,
    issued: &IssuedPosture,
    device: DeviceId,
    key: &rtk_crypto::VerifyingKey,
) -> MemberDeclaration {
    if let Some(classes) = issued.device_classes(device, key) {
        declaration.enforcement = classes.enforcement;
        declaration.unmediated_paths = classes.unmediated_paths.clone();
        declaration.wake_tier = classes.wake_tier;
    }
    declaration.custodian = issued
        .custodian
        .as_ref()
        .and_then(|certificate| certificate.verify(key).ok())
        .filter(|certificate| certificate.device == device)
        .map_or(CustodianClass::Sc3, |certificate| {
            certificate.custodian_class
        });
    declaration
}
impl MemberPosture {
    /// What the identity authority `authority` declares of `device` now, from what `records` hold
    /// about the keys of `set` (§12.1, §12.9). Nothing when `previous` says the same and is young.
    /// `keys` are what it is to name the device by, with [`Self::name`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        principal: PrincipalId,
        device: DeviceId,
        authority: &IdentityAuthorityKeyCertificate,
        set: &ControllerSet,
        active: &BTreeSet<DeviceId>,
        records: &rtk_identity::CustodyRecords,
        keys: Option<&DeviceKeys>,
        previous: Option<&Self>,
        now: Timestamp,
    ) -> Option<Self> {
        let custody = rtk_identity::controller_custody(set, device, active, records);
        let infos: Vec<_> = custody
            .iter()
            .map(rtk_identity::KeyCustodyClass::info)
            .collect();
        let custodian = records
            .custodians
            .get(&device)
            .map(|custodian| custodian.certificate.clone());
        let declaration = MemberDeclaration {
            controller_separation: rtk_identity::controller_set_class(&infos, set.use_threshold())
                .unwrap_or(ControllerSeparation::Cc3),
            custodian: custodian_class(custodian.as_ref()),
            ..Default::default()
        };
        let issued = IssuedPosture {
            authority: authority.clone(),
            controller_set: set.clone(),
            basis: custody.iter().map(|key| key.basis.clone()).collect(),
            stated: records
                .latest(device)
                .and_then(|standing| standing.classes.clone()),
            custodian,
            named: None,
        };
        let controllers: Vec<_> = infos
            .into_iter()
            .map(|info| ControllerLocation {
                key: info.key,
                separation: info.separation,
                on_agent_host: info.on_agent_host,
            })
            .collect();
        if previous.is_some_and(|held| {
            held.declaration == declaration
                && held.controllers == controllers
                && held.issued.as_ref().is_some_and(|held| {
                    held.authority.key == issued.authority.key
                        && held.controller_set == issued.controller_set
                        && held.basis == issued.basis
                        && held.stated == issued.stated
                        && held.custodian == issued.custodian
                        && match (&held.named, keys) {
                            // It counts only while the certificate that came with it does.
                            (Some(named), Some(keys)) => {
                                keys.said_in(&named.statement)
                                    && named.statement.controller_set.as_ref() == Some(set)
                                    && held.authority == issued.authority
                            }
                            (None, None) => true,
                            _ => false,
                        }
                })
                && stands(held.at, now)
        }) {
            return None;
        }
        Some(Self {
            principal,
            device,
            generation: Generation(
                now.as_millis()
                    .max(previous.map_or(0, |held| held.generation.0.saturating_add(1))),
            ),
            at: now,
            expires: now.saturating_add(VALIDITY),
            declaration,
            controllers,
            issued: Some(issued),
        })
    }

    /// The public part members need to check a handover or a removal (§4.6).
    pub fn controller_status(
        &self,
        records: &rtk_identity::CustodyRecords,
    ) -> Result<rtk_identity::ControllerStatus> {
        let issued = self.issued.as_ref().ok_or(Outcome::NotAdmitted)?;
        Ok(rtk_identity::ControllerStatus {
            principal: self.principal,
            deciding: records
                .holds_controllers(self.device, &issued.controller_set)
                .then_some(self.device),
            set: issued.controller_set.clone(),
            authority: issued.authority.clone(),
            at: self.at,
        })
    }

    /// Say in it, signed apart by the identity authority `authority`, whose key `keys` are (§7.11).
    pub fn name(&mut self, keys: DeviceKeys, authority: &rtk_crypto::SigningKey) -> Result<()> {
        let signed = Signed::sign(self.device_name(keys)?, authority)?;
        self.issued
            .as_mut()
            .ok_or(crate::SdkError::Outcome(Outcome::PolicyDenied))?
            .named = Some(signed);
        Ok(())
    }

    /// The exact statement for an authority whose signing key lives in a separate service.
    pub fn device_name(&self, keys: DeviceKeys) -> Result<NamedDevice> {
        let issued = self
            .issued
            .as_ref()
            .ok_or(crate::SdkError::Outcome(Outcome::PolicyDenied))?;
        Ok(NamedDevice {
            kind: Some(keys.kind),
            controller_set: Some(issued.controller_set.clone()),
            principal: self.principal,
            device: self.device,
            key: keys.key,
            controllers: keys.controllers,
            custodian: issued.custodian.clone(),
            settled: keys.settled,
            at: self.at,
            expires: self.expires,
        })
    }
}
/// Check who signed a declaration against the pinned root of its principal's org.
pub(crate) fn verify(signed: &Signed<MemberPosture>, root: &OrgRoot) -> Result<()> {
    match &signed.statement.issued {
        None => signed.verify(&root.key())?,
        Some(issued) => {
            if issued.authority.org != root.org() {
                return Err(Outcome::PolicyDenied.into());
            }
            root.certified(&issued.authority)
                .verify(root, signed.statement.at)?;
            signed.verify(&issued.authority.key)?
        }
    };
    Ok(())
}
/// Which root of `org` stands behind a declaration: the one that signed it, or the one that
/// certifies the identity authority that did.
pub(crate) fn behind(
    tx: &Tx<'_>,
    trust: &crate::TrustAnchors,
    org: rtk_types::OrgId,
    signed: &Signed<MemberPosture>,
) -> Result<SignedBy> {
    let Some(issued) = &signed.statement.issued else {
        return crate::trust::signed_by(tx, trust, org, signed);
    };
    if issued.authority.org != org || signed.verify(&issued.authority.key).is_err() {
        return Ok(SignedBy::Unknown);
    }
    crate::trust::certified_by(tx, trust, &issued.authority, signed.statement.at)
}
/// The controller set a declaration of `facts`' principal is held to: the one its identity journal
/// put in force, where that was read here; before that, the one the authority signed the
/// declaration for, or the credential's.
pub(crate) fn set_of(
    tx: &Tx<'_>,
    facts: &crate::PrincipalFacts,
    posture: &MemberPosture,
) -> Result<Option<ControllerSet>> {
    if let Some(set) = crate::identity_journal::set_in_force(tx, posture.principal)? {
        return Ok(Some(set));
    }
    Ok(match &posture.issued {
        Some(issued) => Some(issued.controller_set.clone()),
        None => facts.credential.statement.controller_set.clone(),
    })
}
fn custodian_class(certificate: Option<&Signed<CustodianKeyCertificate>>) -> CustodianClass {
    certificate.map_or(CustodianClass::Sc3, |certificate| {
        certificate.statement.custodian_class
    })
}
/// Whether each class an authority declared is the one its stated basis gives.
pub(crate) fn bases_match(posture: &MemberPosture) -> bool {
    posture.issued.as_ref().is_none_or(|issued| {
        posture.declaration.custodian == custodian_class(issued.custodian.as_ref())
            && issued.basis.len() == posture.controllers.len()
            && issued
                .basis
                .iter()
                .zip(&posture.controllers)
                .all(|(basis, c)| {
                    basis.separation() == c.separation && basis.on_agent_host() == c.on_agent_host
                })
    })
}
/// An authority's declaration does not replace one the org root signed itself that still stands.
pub(crate) fn may_replace(ctx: &Ctx<'_>, posture: &MemberPosture) -> Result<()> {
    if posture.issued.is_some()
        && let Some(held) = held(ctx.tx, (posture.principal, posture.device))?
        && root_declared(ctx, &held)?
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}
/// Whether `held` is a declaration the org root signed itself that still stands: the deployment
/// classifies its members itself, and the identity authority's declaration does not replace it.
fn root_declared(ctx: &Ctx<'_>, held: &Signed<MemberPosture>) -> Result<bool> {
    let posture = &held.statement;
    if posture.issued.is_some() || ctx.now >= posture.expires {
        return Ok(false);
    }
    if let Some(facts) = crate::facts::load(ctx.tx, posture.principal)?
        && behind(
            ctx.tx,
            &ctx.inner.trust,
            facts.credential.statement.org,
            held,
        )? == SignedBy::Replaced
    {
        return Ok(false);
    }
    let Some(set) = crate::identity_journal::set_in_force(ctx.tx, posture.principal)? else {
        return Ok(true);
    };
    Ok(posture.controllers.len() == set.keys().len()
        && posture
            .controllers
            .iter()
            .all(|c| set.keys().contains(&c.key)))
}
/// The declaration an identity journal entry carries for the principal whose journal it is in.
fn journaled(entry: &IdentityRecord) -> Option<Signed<MemberPosture>> {
    let IdentityRecord::Posture {
        principal,
        declaration,
        ..
    } = entry
    else {
        return None;
    };
    rtk_codec::from_slice_with_limits::<Signed<MemberPosture>>(declaration, LIMITS)
        .ok()
        .filter(|signed| signed.statement.principal == *principal)
}
/// Take on the declaration an identity journal entry of `principal` carries. One that does not
/// check, or that a later one replaced, says nothing.
pub(crate) fn learn(ctx: &mut Ctx<'_>, entry: &IdentityRecord) -> Result<()> {
    let Some(signed) = journaled(entry) else {
        return Ok(());
    };
    let principal = signed.statement.principal;
    if let Err(outcome) = crate::receive::verdict(record(ctx, signed))? {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Journal,
            "a journaled declaration was not taken on",
            principal,
            outcome
        );
    }
    Ok(())
}
/// Take on the last declaration of each device that `principal`'s journal holds and this endpoint
/// could not take on when it read it: it learns of a device from KT or a space, not in the
/// journal's order.
pub(crate) fn catch_up(ctx: &mut Ctx<'_>, principal: PrincipalId) -> Result<()> {
    let own = principal == ctx.principal()?;
    let mut latest = std::collections::BTreeMap::new();
    for (_, entry) in crate::identity_journal::journal_records(ctx.tx, principal, own)? {
        if let Some(signed) = journaled(&entry) {
            latest.insert(
                signed.statement.device,
                (signed.statement.generation, entry),
            );
        }
    }
    for (device, (generation, entry)) in latest {
        if held(ctx.tx, (principal, device))?
            .is_none_or(|held| held.statement.generation < generation)
        {
            learn(ctx, &entry)?;
        }
    }
    Ok(())
}
/// Whether `principal` has, or ever had, a device its agents cannot drive. From the first one on,
/// decisions are confirmed there. Losing it does not bring this machine's shell back as a
/// channel: whoever could remove it could then link their own (§20.1); recovery (§4.6) is the way.
pub(crate) fn has_separate_device(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    let (records, _) = crate::identity_journal::custody(ctx, principal)?;
    if records.had_separate_device() {
        return Ok(true);
    }
    let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(false);
    };
    // What the org declared of a device that was removed since, or did not renew, still counts.
    for entry in &facts.chain {
        if held(ctx.tx, (principal, entry.certificate.statement.device))?.is_some_and(|posture| {
            posture.statement.declaration.controller_separation != ControllerSeparation::Cc3
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}
/// The declarations `authority` owes `principal`'s devices now: one for each active device that
/// stated where it stands, where none is held that says the same and is still young.
fn owed(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    authority: &rtk_crypto::SigningKey,
) -> Result<Vec<IdentityRecord>> {
    if crate::identity_journal::ended(ctx.tx, &ctx.inner.trust, ctx.now, principal)? {
        return Ok(Vec::new());
    }
    let certificate = ctx.identity()?.authority;
    if certificate.key != authority.verifying_key() {
        return Err(Outcome::PolicyDenied.into());
    }
    let (records, active) = crate::identity_journal::custody(ctx, principal)?;
    let Some(set) = crate::identity_journal::state_of(ctx, principal)?.controller_set else {
        return Ok(Vec::new());
    };
    let settled = rtk_identity::SettledReveal::among(
        &crate::identity_journal::applied(ctx, principal, |_| true)?,
        ctx.now,
    );
    // What this authority journaled last is what it said last, also where this endpoint could not
    // take it on because it knows the member's journal and not all of its devices.
    let own = principal == ctx.principal()?;
    let mut said = std::collections::BTreeMap::new();
    for (_, entry) in crate::identity_journal::journal_records(ctx.tx, principal, own)? {
        if let Some(signed) = journaled(&entry)
            && signed.verify(&authority.verifying_key()).is_ok()
        {
            said.insert(signed.statement.device, signed.statement);
        }
    }
    let mut owed = Vec::new();
    for device in active
        .iter()
        .copied()
        .filter(|device| records.latest(*device).is_some())
    {
        let previous = held(ctx.tx, (principal, device))?;
        if let Some(held) = &previous
            && root_declared(ctx, held)?
        {
            continue;
        }
        let keys = DeviceKeys::of(ctx, principal, device, &set, &active, &records, &settled)?;
        let Some(mut posture) = MemberPosture::issue(
            principal,
            device,
            &certificate,
            &set,
            &active,
            &records,
            keys.as_ref(),
            said.get(&device)
                .or(previous.as_ref().map(|held| &held.statement)),
            ctx.now,
        ) else {
            continue;
        };
        if let Some(keys) = keys {
            posture.name(keys, authority)?;
        }
        let status = Signed::sign(posture.controller_status(&records)?, authority)?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "certified public controller status",
            principal
        );
        let signed = Signed::sign(posture, authority)?;
        owed.push(IdentityRecord::Posture {
            status: Some(Box::new(status)),
            principal,
            declaration: rtk_codec::to_vec(&signed)?,
        });
    }
    Ok(owed)
}
impl Endpoint {
    /// As `principal`'s identity authority, whose journal this endpoint has read: the declarations
    /// it owes that principal's devices now (§12.1, §12.9), for that journal.
    pub async fn owed_postures(
        &self,
        principal: PrincipalId,
        authority: &rtk_crypto::SigningKey,
    ) -> Result<Vec<IdentityRecord>> {
        let authority = authority.clone();
        self.run(move |ctx| owed(ctx, principal, &authority)).await
    }
    /// What the touch of a security key is worth on this device: apart from this principal's agents
    /// only where the device's own custodian states that none reaches the person's session (§25 B3).
    pub async fn touch_separation(&self) -> Result<ControllerSeparation> {
        self.run(|ctx| {
            let (records, _) = crate::identity_journal::custody(ctx, ctx.principal()?)?;
            Ok(records.touch_separation(ctx.inner.device))
        })
        .await
    }
    /// Whether this principal has, or ever had, a device its agents cannot drive (§20.1).
    pub async fn had_separate_device(&self) -> Result<bool> {
        self.run(|ctx| has_separate_device(ctx, ctx.principal()?))
            .await
    }
    /// What this device tells the separate identity authority, or
    /// nothing while the authority's last declaration is young and KT carries the custodian: its
    /// latest standing and its custodian, both as journaled.
    pub async fn standing_owed(
        &self,
        custodian_published: bool,
    ) -> Result<
        Option<(
            Signed<rtk_identity::DeviceStanding>,
            Option<Signed<rtk_identity::DeviceCustodian>>,
        )>,
    > {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let (records, _) = crate::identity_journal::custody(ctx, principal)?;
            let Some(standing) = records.latest(ctx.inner.device) else {
                return Ok(None);
            };
            let young = held(ctx.tx, (principal, ctx.inner.device))?.is_some_and(|held| {
                held.statement.at >= standing.at && stands(held.statement.at, ctx.now)
            });
            if young && custodian_published {
                return Ok(None);
            }
            let keys = ctx.inner.keys();
            let custodian = records
                .custodians
                .get(&ctx.inner.device)
                .map(|custodian| Signed::sign(custodian.clone(), keys.signing()))
                .transpose()?;
            Ok(Some((
                Signed::sign(standing.clone(), keys.signing())?,
                custodian,
            )))
        })
        .await
    }
}
