//! Rules agreed before reinitialization (PRD §§7.7, 12.1–12.3, 18.4).
//!
//! The old creator remains the only creator. An organizer gets no role.
//! This is an unsigned description. A source signature is never retargeted.
//! The issuer, destination and new keys are bound separately at admission.
use crate::{AuthorityRules, Result, RoleEdit, SpacePolicy, endpoint::Ctx, space};
use rtk_broker::succession::HistoryGap;
use rtk_types::{Discoverability, Generation, Outcome, PrincipalId, SpaceId};
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Serialize)]
pub(super) struct Rules {
    pub organizer: PrincipalId,
    pub base: SpacePolicy,
    pub group: rtk_mls::GroupPolicy,
    pub roles: BTreeMap<String, RoleEdit>,
    pub limits: BTreeMap<PrincipalId, AuthorityRules>,
    pub reporting_off: bool,
    pub barred: BTreeSet<PrincipalId>,
    pub andons: BTreeMap<crate::AndonScope, crate::Andon>,
}

impl Rules {
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.succession.rules/1",
            self,
        )?)
    }
}

pub(super) fn derive(
    ctx: &Ctx<'_>,
    source: SpaceId,
    anchor: rtk_types::Seq,
    members: &BTreeSet<PrincipalId>,
) -> Result<Rules> {
    let record = space::load(ctx.tx, source)?;
    let old = &record.policy;
    if old.auditor.is_some_and(|a| !members.contains(&a)) {
        return Err(HistoryGap::Auditor.into());
    }
    if members.iter().any(|p| old.is_guest(*p)) {
        return Err(HistoryGap::Guest.into());
    }
    let mut base = old.clone();
    base.clear_governance();
    base.succession = None;
    // They name positions of the old group. Its archive keeps them.
    base.tightenings.clear();
    base.generation = Generation(1);
    base.recovery = None;
    base.card = Default::default();
    base.auto_admit = None;
    base.policy.discoverability = Discoverability::Private;
    base.policy.join_mode = rtk_proto::JoinMode::InviteOnly;
    // Normalize the public root for agreement. The issuer is created
    // independently, never from the old seed or this comparison value.
    base.capability_root = rtk_policy::CapabilityRoot::from_bytes([0; 32]);
    let mut limits = BTreeMap::new();
    for &person in members {
        let expected = space::expected_rights(&base, person);
        if old.rights.get(&person) != Some(&expected) {
            return Err(Outcome::PolicyDenied.into());
        }
        base.rights.insert(person, expected);
    }
    // Keep restrictions on later readmission. Positive rights conferred on
    // someone no longer participating cannot come back with a new leaf.
    for &person in old.authority.keys() {
        let mut rules = old
            .rules(person)
            .ok_or(Outcome::HeaderMismatch)?
            .into_owned();
        if !members.contains(&person) {
            rules.rights = Some(BTreeSet::new());
        } else if rules.revoked {
            return Err(HistoryGap::RevokedMember.into());
        }
        // Grants and explicit exceptions may name old resources.
        // Constraints keep their original scope. In particular an old
        // thread limit must not become a space-wide permission.
        rules.grants.clear();
        rules.export_grants.clear();
        rules.contained_secret_uses.clear();
        rules.host_exports = false;
        limits.insert(person, rules);
    }
    let mut roles = BTreeMap::new();
    for (name, signed) in &old.roles {
        let mut edit = signed.statement.clone();
        if edit.space != source || *name != edit.role {
            return Err(Outcome::HeaderMismatch.into());
        }
        edit.holders
            .retain(|person| members.contains(person) && !old.lapsed(name, *person));
        // Leave expiration, constraints and parents intact. Dropping an
        // expired parent or flattening a role can remove a restriction.
        edit.stop.clear();
        roles.insert(name.clone(), edit);
    }
    crate::space_management::policy_shape(ctx, &base, &record.group)?;
    let barred = old
        .recovery
        .as_ref()
        .map(|r| r.excluded.clone())
        .unwrap_or_default();
    if !members.is_disjoint(&barred) {
        return Err(HistoryGap::RevokedMember.into());
    }
    // Choosing the organizer is a property of the agreed prefix. Using
    // the local clock would change the plan when a role expires while
    // somebody is away. The actual role still expires at the agreed time.
    let at = crate::receive::shown(ctx.tx, source, anchor)?
        .ok_or(HistoryGap::Unverified { position: anchor.0 })?
        .statement
        .delivered_at;
    let organizer = std::iter::once(old.creator)
        .chain(members.iter().copied())
        .find(|p| members.contains(p) && old.exercises(*p, "invite", at))
        .or_else(|| members.first().copied())
        .ok_or(Outcome::NotAdmitted)?;
    Ok(Rules {
        organizer,
        barred,
        andons: crate::andon::held(ctx.tx, source)?,
        base,
        group: record.group,
        roles,
        limits,
        reporting_off: old.reporting.is_some(),
    })
}
