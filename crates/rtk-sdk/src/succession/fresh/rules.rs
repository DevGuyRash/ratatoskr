//! Rules agreed before reinitialization (PRD §§7.7, 12.1–12.3, 18.4).
//!
//! The old creator remains the only creator. An organizer gets no role.
//! This is an unsigned description. A source signature is never retargeted.
//! The issuer, destination and new keys are bound separately at admission.
use super::super::past;
use crate::{AuthorityRules, Result, RoleEdit, SpacePolicy, endpoint::Ctx, space};
use rtk_broker::succession::HistoryGap;
use rtk_types::{Discoverability, Generation, Outcome, PrincipalId, SpaceId};
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Serialize)]
pub(in crate::succession) struct Rules {
    pub organizer: PrincipalId,
    pub base: SpacePolicy,
    pub group: rtk_mls::GroupPolicy,
    pub roles: BTreeMap<String, RoleEdit>,
    pub limits: BTreeMap<PrincipalId, AuthorityRules>,
    pub reporting_off: bool,
    pub barred: BTreeSet<PrincipalId>,
    pub andons: BTreeMap<crate::AndonScope, crate::Andon>,
    /// What the members agreed to keep or drop of later changes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub later: Vec<past::Later>,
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
    later: Option<&[past::Later]>,
) -> Result<Rules> {
    let record = space::load(ctx.tx, source)?;
    let past::Rules {
        policy: old,
        group,
        andons,
    } = match later {
        Some(_) => past::sealed_at(ctx.tx, &record, anchor)?,
        None => past::Rules {
            policy: record.policy,
            group: record.group,
            andons: crate::andon::held(ctx.tx, source)?,
        },
    };
    let old = &old;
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
        // Constraints keep their original scope. In particular an old
        // thread limit must not become a space-wide permission.
        limits.insert(person, past::limits(rules));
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
    let mut rules = Rules {
        organizer,
        barred,
        andons,
        base,
        group,
        roles,
        limits,
        reporting_off: old.reporting.is_some(),
        later: later.unwrap_or_default().to_vec(),
    };
    if let Some(later) = later {
        past::apply(&mut rules, later);
        for &person in members {
            let expected = space::expected_rights(&rules.base, person);
            rules.base.rights.insert(person, expected);
        }
    }
    // With fewer members than before the old number could never be reached.
    rules.base.approval_threshold = rules
        .base
        .approval_threshold
        .min(rules.base.most_approvals());
    crate::space_management::policy_shape(ctx, &rules.base, &rules.group)?;
    Ok(rules)
}
