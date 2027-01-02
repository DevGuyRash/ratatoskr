//! What a space's rules were before each later change (PRD §18.4).
//!
//! Members who lose their server with its stores go on from the last position that all of them have.
//! The rules that count are the ones of that position, and a server that goes silent in the middle
//! can have shown a later change to some of them only. So each device keeps the rules from before a
//! change. After the loss it names what came later: whatever takes something away stays in force, and
//! anything else is dropped and shown, so that an administrator can make it again.
use crate::{
    Andon, AndonScope, AuthorityRules, Result, RoleEdit, SpacePolicy,
    endpoint::Ctx,
    space::{self, SpaceRecord},
    store::{Tx, seq_key},
};
use rtk_broker::succession::{
    Devices, HistoryGap, Offer,
    fresh::{LaterChange, LaterChanges},
};
use rtk_mls::GroupPolicy;
use rtk_policy::Right;
use rtk_proto::Signed;
use rtk_types::{
    DeviceId, DurationMs, EnforcementClass, LinkLevel, Outcome, PrincipalId, Seq, SpaceId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The sealed rules, by the last position at which they were in force.
const SEALED: &str = "space-rules-before";
/// The server's rules, likewise.
const SERVER: &str = "server-rules-before";
/// The server's rules from before a publication of this device that the log has not shown yet.
const PUBLISHING: &str = "server-rules-publishing";
/// The positions whose rules were discarded to make room.
const FORGOTTEN: &str = "space-rules-forgotten";
/// Changes kept for one space. Without the earlier ones an agreement on so old a position fails.
pub(super) const KEPT: usize = 256;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Rules {
    pub policy: SpacePolicy,
    pub group: GroupPolicy,
    pub andons: BTreeMap<AndonScope, Andon>,
}

/// Keep what `old` says, before something at the next position changes it.
pub(crate) fn keep(tx: &Tx<'_>, old: &SpaceRecord) -> Result<()> {
    let key = seq_key(old.space, old.cursor);
    if tx.exists(SEALED, &key)? {
        return Ok(());
    }
    let rules = Rules {
        policy: old.policy.clone(),
        group: old.group.clone(),
        andons: crate::andon::held(tx, old.space)?,
    };
    tx.put(SEALED, &key, &rules)?;
    bound::<Rules>(tx, SEALED, old.space)
}

/// Keep the rules of `old` if `new` has others and somebody is named to take the space over. The
/// change that first names somebody counts too: before it nobody could.
pub(crate) fn changed(tx: &Tx<'_>, old: &SpaceRecord, new: &SpaceRecord) -> Result<()> {
    if (old.policy.succession.is_some() || new.policy.succession.is_some())
        && (old.policy != new.policy || old.group != new.group)
    {
        keep(tx, old)?;
    }
    Ok(())
}

/// The server's rules that the log of `space` showed last. What this device published since is not
/// in it yet.
pub(crate) fn server_shown(tx: &Tx<'_>, space: SpaceId) -> Result<Option<rtk_broker::SpacePolicy>> {
    match tx.get(PUBLISHING, space.as_bytes())? {
        Some(shown) => Ok(Some(shown)),
        None => tx.get(crate::join::BROKER_POLICY, space.as_bytes()),
    }
}

/// The log shows `new` as the server's rules from `seq` on.
pub(crate) fn server_changed(
    tx: &Tx<'_>,
    space: SpaceId,
    new: &rtk_broker::SpacePolicy,
    seq: Seq,
) -> Result<()> {
    let shown = server_shown(tx, space)?;
    let ahead = tx
        .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, space.as_bytes())?
        .is_some_and(|held| held.generation > new.generation);
    if ahead {
        // A later publication of this device is on its way still.
        tx.put(PUBLISHING, space.as_bytes(), new)?;
    } else {
        tx.delete(PUBLISHING, space.as_bytes())?;
        tx.put(crate::join::BROKER_POLICY, space.as_bytes(), new)?;
    }
    let Some(old) = shown else {
        return Ok(());
    };
    if old == *new || (old.succession.is_none() && new.succession.is_none()) {
        return Ok(());
    }
    tx.put(SERVER, &seq_key(space, Seq(seq.0.saturating_sub(1))), &old)?;
    bound::<rtk_broker::SpacePolicy>(tx, SERVER, space)
}

/// The server took new rules from this device. Where they stand in the log comes later, or came
/// already.
pub(crate) fn published(tx: &Tx<'_>, space: SpaceId, new: &rtk_broker::SpacePolicy) -> Result<()> {
    let held: Option<rtk_broker::SpacePolicy> =
        tx.get(crate::join::BROKER_POLICY, space.as_bytes())?;
    if let Some(held) = held {
        if held.generation >= new.generation {
            return Ok(());
        }
        if !tx.exists(PUBLISHING, space.as_bytes())? {
            tx.put(PUBLISHING, space.as_bytes(), &held)?;
        }
    }
    tx.put(crate::join::BROKER_POLICY, space.as_bytes(), new)
}

fn bound<T: Serialize + serde::de::DeserializeOwned>(
    tx: &Tx<'_>,
    kind: &str,
    space: SpaceId,
) -> Result<()> {
    let held = tx.scan_after::<T>(kind, space.as_bytes(), None, KEPT + 1)?;
    if held.len() > KEPT
        && let Some((key, _)) = held.first()
    {
        let at = position(key)?;
        let mut known = tx
            .get::<BTreeSet<Seq>>(FORGOTTEN, space.as_bytes())?
            .unwrap_or_default();
        known.insert(at);
        tx.put(FORGOTTEN, space.as_bytes(), &known)?;
        tx.delete(kind, key)?;
    }
    Ok(())
}

fn position(key: &[u8]) -> Result<Seq> {
    let end: [u8; 8] = crate::store::exact(
        key.get(16..).unwrap_or_default(),
        "position of earlier rules",
    )?;
    Ok(Seq(u64::from_be_bytes(end)))
}

fn from(space: SpaceId, seq: Seq) -> Option<Vec<u8>> {
    seq.0
        .checked_sub(1)
        .map(|before| seq_key(space, Seq(before)))
}

fn remembered(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    let mut gone = tx
        .get::<BTreeSet<Seq>>(FORGOTTEN, space.as_bytes())?
        .unwrap_or_default();
    gone.retain(|at| *at >= seq);
    if gone.is_empty() {
        return Ok(());
    }
    gone.extend(changes(tx, space, seq, Seq(u64::MAX))?);
    Err(HistoryGap::TooManyChanges {
        changes: gone.len(),
        kept: KEPT,
    }
    .into())
}

/// The sealed rules of `record`'s space at `seq`.
pub(crate) fn sealed_at(tx: &Tx<'_>, record: &SpaceRecord, seq: Seq) -> Result<Rules> {
    let space = record.space;
    remembered(tx, space, seq)?;
    let held = tx.scan_after::<Rules>(SEALED, space.as_bytes(), from(space, seq).as_deref(), 1)?;
    match held.into_iter().next() {
        Some((_, rules)) => Ok(rules),
        None => now(tx, record),
    }
}

fn now(tx: &Tx<'_>, record: &SpaceRecord) -> Result<Rules> {
    Ok(Rules {
        policy: record.policy.clone(),
        group: record.group.clone(),
        andons: crate::andon::held(tx, record.space)?,
    })
}

/// The server's rules of `space` at `seq`.
pub(crate) fn server_at(
    tx: &Tx<'_>,
    space: SpaceId,
    seq: Seq,
) -> Result<Option<rtk_broker::SpacePolicy>> {
    remembered(tx, space, seq)?;
    let held = tx.scan_after(SERVER, space.as_bytes(), from(space, seq).as_deref(), 1)?;
    Ok(match held.into_iter().next() {
        Some((_, policy)) => Some(policy),
        None => server_shown(tx, space)?,
    })
}

/// The positions before `end`, from `start` on, after which any rules changed here.
fn changes(tx: &Tx<'_>, space: SpaceId, start: Seq, end: Seq) -> Result<BTreeSet<Seq>> {
    let after = from(space, start);
    let mut found = BTreeSet::new();
    for (key, _) in tx.scan_after::<Rules>(SEALED, space.as_bytes(), after.as_deref(), KEPT + 1)? {
        found.insert(position(&key)?);
    }
    for (key, _) in tx.scan_after::<rtk_broker::SpacePolicy>(
        SERVER,
        space.as_bytes(),
        after.as_deref(),
        KEPT + 1,
    )? {
        found.insert(position(&key)?);
    }
    found.retain(|at| *at < end);
    Ok(found)
}

/// Where the next description has to stand if the rules at `at` are not the ones described.
pub(crate) fn earlier(tx: &Tx<'_>, space: SpaceId, at: Seq) -> Result<HistoryGap> {
    let position = changes(tx, space, Seq(0), at)?
        .last()
        .map_or_else(|| at.0.saturating_sub(1), |before| before.0);
    Ok(HistoryGap::Rules { position })
}

/// The first position that a comparison can agree on if the rules are described as they are at
/// `described`: after the change before that. What came earlier concerns nobody any more.
pub(crate) fn settled(tx: &Tx<'_>, space: SpaceId, described: Seq) -> Result<Seq> {
    let forgotten = tx
        .get::<BTreeSet<Seq>>(FORGOTTEN, space.as_bytes())?
        .unwrap_or_default();
    let held = changes(tx, space, Seq(0), described)?;
    let last = held
        .last()
        .max(forgotten.range(..described).next_back())
        .copied();
    Ok(last.map_or(Seq(0), |before| Seq(before.0 + 1)))
}

/// The rules described at `described` have to be the ones of `agreed` here.
pub(crate) fn unchanged(tx: &Tx<'_>, space: SpaceId, agreed: Seq, described: Seq) -> Result<()> {
    let (start, end) = (agreed.min(described), agreed.max(described));
    if changes(tx, space, start, end)?.is_empty() {
        return Ok(());
    }
    Err(HistoryGap::Rules { position: agreed.0 }.into())
}

/// What both sides of a comparison have to have described alike.
pub(crate) fn digest(rules: &Rules) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.succession.settings/1",
        &(&rules.policy, &rules.group),
    )?)
}

/// One change after the agreed position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Later {
    pub position: Seq,
    pub change: Change,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Change {
    Taken(Box<Taking>),
    /// It gives something, or nobody can tell. Only its description is kept.
    Dropped(String),
}

/// What a change took away. Each says how things stood after it. Applying it only ever narrows, so
/// neither the order nor a repetition matters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Taking {
    Person(PrincipalId),
    /// By the place of the device in the space.
    Device(DeviceId),
    Role(RoleEdit),
    NoRole(String),
    Limits(PrincipalId, AuthorityRules),
    Settings(Settings),
    Reporting,
    Stop(AndonScope, Andon),
    Deadline(rtk_retention::policy::Tightening),
}

/// The space's own limits that can be compared as stricter or looser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Settings {
    retention: Option<DurationMs>,
    staleness: DurationMs,
    witnesses: u64,
    approvals: usize,
    linked: BTreeSet<Right>,
    rejoin: bool,
    notices: bool,
    webhooks: bool,
    growth_hold: bool,
    effect_approvals: bool,
    publishers_only: bool,
    when_addressed: bool,
    named_secrets: bool,
    no_links: BTreeSet<LinkLevel>,
    checkpoints: BTreeSet<String>,
    enforcement: Option<EnforcementClass>,
    agents: Option<u32>,
}

/// The smaller of two limits of which none means unlimited.
fn lower<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// The rights that both sets give, a part of one counting where the other gives the whole.
fn shared(a: &BTreeSet<Right>, b: &BTreeSet<Right>) -> BTreeSet<Right> {
    let within = |x: &BTreeSet<Right>, y: &BTreeSet<Right>| -> Vec<Right> {
        x.iter()
            .filter(|right| y.iter().any(|whole| whole.covers(right)))
            .cloned()
            .collect()
    };
    within(a, b).into_iter().chain(within(b, a)).collect()
}

impl Settings {
    pub(super) fn of(policy: &SpacePolicy, group: &GroupPolicy) -> Self {
        let template = &policy.policy;
        Self {
            retention: policy.retention_ceiling,
            staleness: policy.kt_max_staleness,
            witnesses: policy.witness_k,
            approvals: policy.approval_threshold,
            linked: policy.linked_ceiling.clone(),
            rejoin: group.external_rejoin,
            notices: template.notify_allowed,
            webhooks: template.webhooks_allowed,
            growth_hold: template.expansion_hold,
            effect_approvals: template.approvals_on_e3,
            publishers_only: template.publishers_only,
            when_addressed: template.respond_only_when_addressed,
            named_secrets: template.contained_secret_named_only,
            no_links: template.disabled_link_levels.clone(),
            checkpoints: template.checkpoint_before.clone(),
            enforcement: template.min_s2_enforcement,
            agents: template.swarm_budget,
        }
    }

    pub(super) fn set(&self, policy: &mut SpacePolicy, group: &mut GroupPolicy) {
        policy.retention_ceiling = self.retention;
        if let Some(ceiling) = self.retention {
            policy.retention_floor = policy.retention_floor.min(ceiling);
        }
        policy.kt_max_staleness = self.staleness;
        policy.witness_k = self.witnesses;
        policy.approval_threshold = self.approvals;
        policy.linked_ceiling.clone_from(&self.linked);
        group.external_rejoin = self.rejoin;
        let template = &mut policy.policy;
        template.notify_allowed = self.notices;
        template.webhooks_allowed = self.webhooks;
        template.expansion_hold = self.growth_hold;
        template.approvals_on_e3 = self.effect_approvals;
        template.publishers_only = self.publishers_only;
        template.respond_only_when_addressed = self.when_addressed;
        template.contained_secret_named_only = self.named_secrets;
        template.disabled_link_levels.clone_from(&self.no_links);
        template.checkpoint_before.clone_from(&self.checkpoints);
        template.min_s2_enforcement = self.enforcement;
        template.swarm_budget = self.agents;
    }

    pub(super) fn stricter(&self, other: &Self) -> Self {
        Self {
            retention: lower(self.retention, other.retention),
            staleness: self.staleness.min(other.staleness),
            witnesses: self.witnesses.max(other.witnesses),
            approvals: self.approvals.max(other.approvals),
            linked: shared(&self.linked, &other.linked),
            rejoin: self.rejoin && other.rejoin,
            notices: self.notices && other.notices,
            webhooks: self.webhooks && other.webhooks,
            growth_hold: self.growth_hold || other.growth_hold,
            effect_approvals: self.effect_approvals || other.effect_approvals,
            publishers_only: self.publishers_only || other.publishers_only,
            when_addressed: self.when_addressed || other.when_addressed,
            named_secrets: self.named_secrets || other.named_secrets,
            no_links: &self.no_links | &other.no_links,
            checkpoints: &self.checkpoints | &other.checkpoints,
            enforcement: self.enforcement.max(other.enforcement),
            agents: lower(self.agents, other.agents),
        }
    }

    /// Of what `policy` and a late change ask for together, what the space can meet: more witnesses
    /// than the group names, or more approvals than it has members, could never answer.
    pub(super) fn with_late(&self, late: &Self, policy: &SpacePolicy, group: &GroupPolicy) -> Self {
        let mut both = self.stricter(late);
        both.witnesses = both
            .witnesses
            .min((group.witness_keys.len() as u64).max(self.witnesses));
        both.approvals = both
            .approvals
            .min(policy.most_approvals().max(self.approvals));
        both
    }

    /// The names of what differs, for a person.
    fn differences(&self, other: &Self) -> String {
        let named = [
            ("how long messages stay", self.retention != other.retention),
            (
                "how old the key record may be",
                self.staleness != other.staleness,
            ),
            ("the number of witnesses", self.witnesses != other.witnesses),
            ("the number of approvals", self.approvals != other.approvals),
            ("the rights of linked services", self.linked != other.linked),
            (
                "rejoining without an invitation",
                self.rejoin != other.rejoin,
            ),
            ("notices", self.notices != other.notices),
            ("webhooks", self.webhooks != other.webhooks),
            (
                "the hold after growth",
                self.growth_hold != other.growth_hold,
            ),
            (
                "approval of outside actions",
                self.effect_approvals != other.effect_approvals,
            ),
            (
                "who may publish",
                self.publishers_only != other.publishers_only,
            ),
            (
                "answering only when addressed",
                self.when_addressed != other.when_addressed,
            ),
            (
                "the use of secrets",
                self.named_secrets != other.named_secrets,
            ),
            ("links", self.no_links != other.no_links),
            ("checkpoints", self.checkpoints != other.checkpoints),
            (
                "how strictly a device has to be confined",
                self.enforcement != other.enforcement,
            ),
            ("the number of agents", self.agents != other.agents),
        ];
        let names: Vec<_> = named
            .into_iter()
            .filter_map(|(name, differs)| differs.then_some(name))
            .collect();
        names.join(", ")
    }
}

/// The parts of a role that decide what it allows.
pub(super) fn narrower(a: &RoleEdit, b: &RoleEdit) -> RoleEdit {
    let mut role = a.clone();
    role.rights = shared(&a.rights, &b.rights);
    role.constraints.extend(b.constraints.iter().cloned());
    role.holders.retain(|person| b.holders.contains(person));
    role.expires = lower(a.expires, b.expires);
    role
}

pub(super) fn same_role(a: &RoleEdit, b: &RoleEdit) -> bool {
    a.rights == b.rights
        && a.constraints == b.constraints
        && a.holders == b.holders
        && a.parents == b.parents
        && a.expires == b.expires
}

/// Somebody's limits without what never moves to another space: grants and explicit exceptions may
/// name old resources.
pub(super) fn limits(mut rules: AuthorityRules) -> AuthorityRules {
    rules.grants.clear();
    rules.export_grants.clear();
    rules.contained_secret_uses.clear();
    rules.host_exports = false;
    rules
}

pub(super) fn stricter(
    a: &AuthorityRules,
    b: &AuthorityRules,
    usual: &BTreeSet<Right>,
) -> AuthorityRules {
    let mut rules = a.clone();
    rules.rights = match (&a.rights, &b.rights) {
        (a, None) => a.clone(),
        (None, Some(b)) => Some(shared(usual, b)),
        (Some(a), Some(b)) => Some(shared(a, b)),
    };
    rules.inherited = a.inherited.attenuate(b.inherited.as_set().iter().cloned());
    let (own, other) = (&mut rules.restrictions, &b.restrictions);
    own.denied_rights
        .extend(other.denied_rights.iter().cloned());
    own.denied_operations
        .extend(other.denied_operations.iter().cloned());
    own.pause_dispatch |= other.pause_dispatch;
    own.stop_execution |= other.stop_execution;
    for (right, class) in b.minimums.requirements() {
        rules.minimums.require(right.clone(), class);
    }
    rules.revoked |= b.revoked;
    rules
}

pub(super) fn same_limits(a: &AuthorityRules, b: &AuthorityRules) -> bool {
    let mut b = b.clone();
    b.restrictions.authority_generation = a.restrictions.authority_generation;
    *a == b
}

/// A role as it counts: without those whose hold on it ended.
fn role(policy: &SpacePolicy, name: &str) -> Option<RoleEdit> {
    let mut edit = policy.roles.get(name)?.statement.clone();
    edit.holders.retain(|person| !policy.lapsed(name, *person));
    Some(edit)
}

/// What is left of the rules once everything that is compared on its own is out.
fn rest(rules: &Rules) -> (SpacePolicy, GroupPolicy) {
    let (mut policy, mut group) = (rules.policy.clone(), rules.group.clone());
    policy.clear_governance();
    policy.succession = None;
    policy.tightenings.clear();
    policy.generation = Default::default();
    policy.recovery = None;
    policy.card = Default::default();
    policy.auto_admit = None;
    policy.retention_floor = Default::default();
    Settings {
        retention: None,
        staleness: Default::default(),
        witnesses: 0,
        approvals: 0,
        linked: BTreeSet::new(),
        rejoin: false,
        notices: false,
        webhooks: false,
        growth_hold: false,
        effect_approvals: false,
        publishers_only: false,
        when_addressed: false,
        named_secrets: false,
        no_links: BTreeSet::new(),
        checkpoints: BTreeSet::new(),
        enforcement: None,
        agents: None,
    }
    .set(&mut policy, &mut group);
    (policy, group)
}

fn compare(before: &Rules, after: &Rules) -> Vec<Change> {
    let mut found = Vec::new();
    let (old, new) = (&before.policy, &after.policy);
    let taken = |taking| Change::Taken(Box::new(taking));
    for person in old.rights.keys().filter(|p| !new.rights.contains_key(p)) {
        found.push(taken(Taking::Person(*person)));
    }
    for person in new.rights.keys().filter(|p| !old.rights.contains_key(p)) {
        found.push(Change::Dropped(format!("{person} joined")));
    }
    let names: BTreeSet<_> = old.roles.keys().chain(new.roles.keys()).collect();
    for name in names {
        match (role(old, name), role(new, name)) {
            (Some(_), None) => found.push(taken(Taking::NoRole(name.clone()))),
            (None, Some(_)) => found.push(Change::Dropped(format!("the new role {name}"))),
            (Some(was), Some(is)) if !same_role(&was, &is) => {
                let both = narrower(&was, &is);
                if !same_role(&both, &was) {
                    found.push(taken(Taking::Role(is.clone())));
                }
                if !same_role(&both, &is) {
                    found.push(Change::Dropped(format!(
                        "what the role {name} gained or what changed about it otherwise"
                    )));
                }
            }
            _ => {}
        }
    }
    for person in new.rights.keys().filter(|p| old.rights.contains_key(p)) {
        let read = |policy: &SpacePolicy| {
            policy
                .rules(*person)
                .map(|rules| limits(rules.into_owned()))
                .unwrap_or_default()
        };
        let (was, is) = (read(old), read(new));
        let both = stricter(&was, &is, &space::expected_rights(old, *person));
        if !same_limits(&both, &was) {
            found.push(taken(Taking::Limits(*person, is.clone())));
        }
        if !same_limits(&both, &is) {
            found.push(Change::Dropped(format!(
                "what {person} was allowed again or in addition"
            )));
        }
    }
    let (was, is) = (
        Settings::of(old, &before.group),
        Settings::of(new, &after.group),
    );
    let both = was.stricter(&is);
    if both != was {
        found.push(taken(Taking::Settings(is.clone())));
    }
    if both != is {
        found.push(Change::Dropped(format!(
            "looser rules for {}",
            both.differences(&is)
        )));
    }
    if rest(before) != rest(after) {
        found.push(Change::Dropped(
            "other rules of the conversation, such as its name or who may write to its records"
                .into(),
        ));
    }
    if old.reporting != new.reporting {
        found.push(match &new.reporting {
            Some(policy) if policy.recipient.is_none() => taken(Taking::Reporting),
            _ => Change::Dropped("a change of who receives reports".into()),
        });
    }
    if old.succession != new.succession {
        found.push(Change::Dropped(
            "a change of the servers that may take over".into(),
        ));
    }
    for rule in new
        .tightenings
        .iter()
        .filter(|r| !old.tightenings.contains(r))
    {
        found.push(taken(Taking::Deadline(*rule)));
    }
    let scopes: BTreeSet<_> = before.andons.keys().chain(after.andons.keys()).collect();
    for scope in scopes {
        let state = |rules: &Rules| rules.andons.get(scope).copied().unwrap_or_default();
        let (was, is) = (state(before), state(after));
        let raised = Andon {
            pause_dispatch: is.pause_dispatch && !was.pause_dispatch,
            stop_execution: is.stop_execution && !was.stop_execution,
        };
        if raised.engaged() {
            found.push(taken(Taking::Stop(*scope, raised)));
        }
        if (was.pause_dispatch && !is.pause_dispatch) || (was.stop_execution && !is.stop_execution)
        {
            found.push(Change::Dropped(format!(
                "the end of the stop {}",
                of(*scope)
            )));
        }
    }
    found
}

fn of(scope: AndonScope) -> String {
    match scope {
        AndonScope::Space => "of all work".into(),
        AndonScope::Principal(person) => format!("of {person}'s work"),
    }
}

/// Everything that changed here after `start`, as this device took it, with the rules compared from
/// `described` on. Between the two no rules changed ([`unchanged`]).
pub(super) fn later(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    start: Seq,
    described: Seq,
) -> Result<Vec<Later>> {
    let record = space::load(ctx.tx, space)?;
    remembered(ctx.tx, space, described)?;
    let after = from(space, described);
    let mut states = ctx
        .tx
        .scan_after::<Rules>(SEALED, space.as_bytes(), after.as_deref(), KEPT + 1)?
        .into_iter()
        .map(|(key, rules)| Ok((position(&key)?, rules)))
        .collect::<Result<Vec<_>>>()?;
    let mut explained: BTreeSet<Seq> = states.iter().map(|(at, _)| Seq(at.0 + 1)).collect();
    states.push((record.cursor, now(ctx.tx, &record)?));
    let mut found = Vec::new();
    for pair in states.windows(2) {
        if let [(at, before), (_, after)] = pair {
            let position = Seq(at.0 + 1);
            found.extend(
                compare(before, after)
                    .into_iter()
                    .map(|change| Later { position, change }),
            );
        }
    }
    let here = super::own_devices(ctx, space)?;
    for (device, position) in crate::removal::departures(ctx.tx, space, start)? {
        explained.insert(position);
        if !here.contains_key(&device) {
            let change = Change::Taken(Box::new(Taking::Device(device)));
            found.push(Later { position, change });
        }
    }
    let mut unread = Vec::new();
    for n in start.0 + 1..=record.cursor.0 {
        let position = Seq(n);
        if !explained.contains(&position)
            && let Some(change) = super::fresh::unread(ctx, space, position)?
        {
            unread.push((position, change));
        }
    }
    // The newest ones one by one, which is as many as anybody can look into.
    let older = unread.len().saturating_sub(KEPT);
    if let Some((position, _)) = older.checked_sub(1).and_then(|last| unread.get(last)) {
        let change = Change::Dropped(format!(
            "{older} items up to here that this device does not have or could not judge"
        ));
        found.push(Later {
            position: *position,
            change,
        });
    }
    found.extend(unread.drain(older..).map(|(position, change)| Later {
        position,
        change: Change::Dropped(change.into()),
    }));
    Ok(found)
}

/// The changes that the members' signed accounts name after `agreed`, each once, with the people
/// who know of it.
pub(super) fn known(
    offer: &Offer,
    devices: &Devices,
    accounts: &[Signed<LaterChanges>],
    agreed: Seq,
) -> Result<Vec<(Later, BTreeSet<PrincipalId>)>> {
    let inspection = offer
        .rebuilt()
        .map_err(super::refused)?
        .ok_or(Outcome::Fenced)
        .and_then(|(policy, devices, _)| {
            offer
                .proposal
                .statement(&policy, &devices)
                .map_err(|e| rtk_types::HasOutcome::outcome(&e))
        })?
        .anchor
        .hash;
    let mut found: BTreeMap<(Seq, Vec<u8>), (Later, BTreeSet<PrincipalId>)> = BTreeMap::new();
    for account in accounts {
        let (person, key) = devices
            .get(&account.statement.device)
            .ok_or(Outcome::PolicyDenied)?;
        let read = account.verify(key)?;
        if read.inspection != inspection {
            return Err(Outcome::PolicyStaleSyncRequired.into());
        }
        for later in rtk_codec::from_slice::<Vec<Later>>(&read.changes)? {
            if later.position > agreed {
                let key = (later.position, rtk_codec::to_vec(&later.change)?);
                found
                    .entry(key)
                    .or_insert_with(|| (later, BTreeSet::new()))
                    .1
                    .insert(*person);
            }
        }
    }
    Ok(found.into_values().collect())
}

/// The people of the space whose devices gave no account.
pub(super) fn unheard(
    devices: &Devices,
    accounts: &[Signed<LaterChanges>],
) -> BTreeSet<PrincipalId> {
    let heard: BTreeSet<_> = accounts
        .iter()
        .filter_map(|account| devices.get(&account.statement.device))
        .map(|(person, _)| *person)
        .collect();
    let people = devices.values().map(|(person, _)| *person);
    people.filter(|person| !heard.contains(person)).collect()
}

/// Nobody agrees to a list that leaves out a restriction known here.
pub(super) fn complete(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    agreed: Seq,
    listed: &[Later],
) -> Result<()> {
    for own in later(ctx, space, agreed, agreed)? {
        if matches!(own.change, Change::Taken(_)) && !listed.contains(&own) {
            let position = own.position.0;
            return Err(HistoryGap::Later { position }.into());
        }
    }
    Ok(())
}

/// The list as people are shown it.
pub(super) fn shown(
    known: &[(Later, BTreeSet<PrincipalId>)],
    devices: &Devices,
) -> Vec<LaterChange> {
    known
        .iter()
        .map(|(later, people)| {
            let (applied, text) = match &later.change {
                Change::Dropped(text) => (false, text.clone()),
                Change::Taken(taking) => {
                    let holder = match &**taking {
                        Taking::Device(device) => devices.get(device).map(|(person, _)| *person),
                        _ => None,
                    };
                    (true, describe(taking, holder))
                }
            };
            LaterChange {
                position: later.position,
                applied,
                text,
                known_to: people.clone(),
            }
        })
        .collect()
}

/// `holder` is whose device [`Taking::Device`] means.
pub(super) fn describe(taking: &Taking, holder: Option<PrincipalId>) -> String {
    match taking {
        Taking::Person(person) => format!("{person} was removed"),
        Taking::Device(device) => match holder {
            Some(person) => format!("device {device} of {person} was removed"),
            None => format!("device {device} was removed"),
        },
        Taking::Role(role) => format!("the role {} was limited", role.role),
        Taking::NoRole(name) => format!("the role {name} was taken from everybody"),
        Taking::Limits(person, rules) if rules.revoked => {
            format!("{person} lost all authority")
        }
        Taking::Limits(person, _) => format!("{person} was limited"),
        Taking::Settings(_) => {
            "stricter rules for the conversation, as far as its members and witnesses can meet them"
                .into()
        }
        Taking::Reporting => "reports were switched off".into(),
        Taking::Stop(scope, _) => format!("a stop {}", of(*scope)),
        Taking::Deadline(_) => "an earlier deletion time for messages already sent".into(),
    }
}

/// The people who may not go on, and the devices that nobody may use.
pub(super) fn gone(later: &[Later]) -> (BTreeSet<PrincipalId>, BTreeSet<DeviceId>) {
    let (mut people, mut devices) = (BTreeSet::new(), BTreeSet::new());
    for taking in taken(later) {
        match taking {
            Taking::Person(person) => {
                people.insert(*person);
            }
            Taking::Limits(person, rules) if rules.revoked => {
                people.insert(*person);
            }
            Taking::Device(device) => {
                devices.insert(*device);
            }
            _ => {}
        }
    }
    (people, devices)
}

fn taken(later: &[Later]) -> impl Iterator<Item = &Taking> {
    later.iter().filter_map(|later| match &later.change {
        Change::Taken(taking) => Some(&**taking),
        Change::Dropped(_) => None,
    })
}

/// The deletion times that a member may not have heard of.
pub(super) fn deadlines(later: &[Later]) -> Vec<rtk_retention::policy::Tightening> {
    taken(later)
        .filter_map(|taking| match taking {
            Taking::Deadline(rule) => Some(*rule),
            _ => None,
        })
        .collect()
}

/// Put what was taken away into the rules of the agreed position.
pub(super) fn apply(rules: &mut super::fresh::rules::Rules, later: &[Later]) {
    for taking in taken(later) {
        match taking {
            Taking::Person(_) | Taking::Device(_) | Taking::Deadline(_) => {}
            Taking::Role(after) => {
                if let Some(role) = rules.roles.get_mut(&after.role) {
                    *role = narrower(role, after);
                }
            }
            // A role that was built on this one keeps its parent, so nothing widens.
            Taking::NoRole(name) => {
                if let Some(role) = rules.roles.get_mut(name) {
                    role.holders.clear();
                }
            }
            Taking::Limits(person, after) => {
                let usual = space::expected_rights(&rules.base, *person);
                let own = rules.limits.entry(*person).or_default();
                *own = stricter(own, after, &usual);
            }
            Taking::Settings(after) => {
                Settings::of(&rules.base, &rules.group)
                    .with_late(after, &rules.base, &rules.group)
                    .set(&mut rules.base, &mut rules.group);
            }
            Taking::Reporting => rules.reporting_off = true,
            Taking::Stop(scope, raised) => {
                let stop = rules.andons.entry(*scope).or_default();
                stop.pause_dispatch |= raised.pause_dispatch;
                stop.stop_execution |= raised.stop_execution;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rights(names: &[&str]) -> BTreeSet<Right> {
        names
            .iter()
            .map(|name| Right::new(*name).unwrap())
            .collect()
    }

    /// A part of a wider right survives, whichever side names the whole.
    #[test]
    fn shared_rights_are_the_narrower_of_both() {
        let (wide, part) = (rights(&["spend", "invite"]), rights(&["spend:travel"]));
        assert_eq!(shared(&wide, &part), part);
        assert_eq!(shared(&part, &wide), part);
        assert!(shared(&rights(&["invite"]), &part).is_empty());
    }

    /// Whatever order the changes arrive in, limits only get tighter.
    #[test]
    fn limits_never_widen() {
        let usual = rights(&["send", "read", "react"]);
        let none = AuthorityRules::default();
        let less = AuthorityRules {
            rights: Some(rights(&["send", "read", "invite"])),
            ..Default::default()
        };
        let least = AuthorityRules {
            rights: Some(rights(&["read"])),
            revoked: true,
            ..Default::default()
        };
        let once = stricter(&none, &less, &usual);
        assert_eq!(once.rights, Some(rights(&["send", "read"])));
        let both = stricter(&once, &least, &usual);
        assert_eq!(
            both,
            stricter(&stricter(&none, &least, &usual), &less, &usual)
        );
        assert_eq!(both, stricter(&both, &none, &usual));
        assert!(both.revoked);
    }
}
