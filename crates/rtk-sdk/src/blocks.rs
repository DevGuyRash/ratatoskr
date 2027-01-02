//! A person's blocks on every device of theirs (PRD §12.9 `consent:narrow`; "blocking is local").
//!
//! Each device keeps its own manifest and counts its versions by itself, so a block travels apart
//! from it: sealed into the note-to-self (§6.11), which nobody but this principal's own devices can
//! read. Neither the broker nor the blocked learns of it, and no other space carries anything. A
//! device that shares no note-to-self with the one that blocked hears nothing
//! ([`Endpoint::devices_without_blocks`]).
//!
//! What a device says there is every block it knows and not what changed. So one word makes good what
//! an earlier one lost, and a device that is let in later gets them all with its first one.
//!
//! Several devices can refuse the same person the same thing. Each one's decision is kept by itself, and
//! the refusal holds while one of them stands. Only the device itself counts its decision up, so an old
//! word that comes late changes nothing, and what one device lifts leaves standing what another one
//! decided meanwhile (§12.9: concurrent narrowings take the stricter of each).
//!
//! A block needs no controller. Lifting one does (§12.9 `consent:loosen`), so what is said there of a
//! lifted block only points to the controllers' statement: each device goes by its own copy of the
//! identity journal, and keeps the block until it has read there that the statement took effect.
use rtk_env::log::{Step, note};
use rtk_identity::{IdentityState, StatementState};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentSubject, ControlPayload,
    ControllerStatementBody, Payload,
};
use rtk_types::{DeviceId, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::endpoint::Ctx;
use crate::space::{SpaceKind, SpaceRecord};
use crate::{Endpoint, Result};

/// The actions covered by a personal block (§12.9).
pub const BLOCK_ACTIONS: [ConsentAction; 7] = [
    ConsentAction::Contact,
    ConsentAction::Admission,
    ConsentAction::Dispatch,
    ConsentAction::Secrets,
    ConsentAction::Wake,
    ConsentAction::Mention,
    ConsentAction::ReplyNotification,
];

/// A new device can lack even the knowledge that there was a block.
/// Keep this separate from the signed manifest so neither a default
/// nor replay of a pre-loss allowance can silently lift the restriction.
const RECOVERED: &str = "blocks-after-recovery";

pub(crate) fn installed(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    let facts = crate::facts::load(ctx.tx, principal)?.ok_or(rtk_types::Outcome::NotAdmitted)?;
    let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    if let Some(device) = set.recovered_through(ctx.inner.device) {
        ctx.tx
            .put(RECOVERED, principal.as_bytes(), &(device, true))?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Consent,
            "recovered device waits for a controller reset before reopening contact",
            principal,
            device
        );
    }
    Ok(())
}

fn reconcile_recovery(ctx: &Ctx<'_>, state: &IdentityState) -> Result<()> {
    let principal = ctx.principal()?;
    let Some((device, held)) = ctx
        .tx
        .get::<(DeviceId, bool)>(RECOVERED, principal.as_bytes())?
    else {
        return Ok(());
    };
    let (reset, _) = crate::identity_journal::resets(ctx, state)?;
    let waiting = !state.recoveries.iter().any(|record| {
        record.position < reset
            && record.announcement.statement.device == Some(device)
            && record.announcement.statement.kind
                == rtk_identity::RecoveryEventKind::RecoveredWithRecoveryKey
            && record.event.is_some()
    });
    if waiting != held {
        crate::consent::changing(ctx)?;
        ctx.tx
            .put(RECOVERED, principal.as_bytes(), &(device, waiting))?;
        rtk_env::log::note!(
            Change,
            rtk_env::log::Step::Consent,
            "rechecked controller reset after device recovery",
            from = held,
            to = waiting,
            principal,
            device
        );
    }
    Ok(())
}

pub(crate) fn restrict_recovery(
    ctx: &Ctx<'_>,
    manifest: &mut Option<ConsentManifest>,
) -> Result<()> {
    let principal = ctx.principal()?;
    if !matches!(
        ctx.tx
            .get::<(DeviceId, bool)>(RECOVERED, principal.as_bytes())?,
        Some((_, true))
    ) {
        return Ok(());
    }
    let rules = &mut manifest
        .get_or_insert_with(|| ConsentManifest {
            principal,
            version: 0,
            base_version: None,
            rules: Vec::new(),
            issued_at: ctx.now,
        })
        .rules;
    for action in BLOCK_ACTIONS {
        let rule = ConsentRule::new(
            ConsentSubject::Anyone,
            action,
            ConsentDecision::Deny,
            None,
            rtk_proto::ConsentScope::Global,
            None,
            false,
            None,
            None,
        )?;
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    Ok(())
}

/// The control that carries this principal's blocks between its own devices.
pub(crate) const CONTROL: &str = "rtk-sdk.blocks/1";
pub(crate) const CHANGES_CONTROL: &str = "rtk-sdk.private-consent";
const EDITS: &str = "consent-narrowings";
const APPLIED: &str = "consent-narrowings-applied";

#[derive(Serialize, Deserialize)]
enum Change {
    Edit(ConsentManifest, ConsentManifest),
    Reissue(Box<rtk_proto::SignedControllerStatement>),
    Stop(SpaceId, PrincipalId, DeviceId, u64),
    Hours(crate::quiet_hours::SharedHours),
}

pub(crate) fn reissued(
    ctx: &mut Ctx<'_>,
    statement: &rtk_proto::SignedControllerStatement,
) -> Result<()> {
    if statement
        .statement
        .body
        .next_manifest()
        .is_none_or(|m| m.base_version.is_none())
    {
        return Ok(());
    }
    let change = Change::Reissue(Box::new(statement.clone()));
    let id = rtk_proto::tagged_digest("ratatoskr.sdk.consent-edit", &change)?;
    ctx.tx.put(EDITS, &id, &change)?;
    ctx.tx.put(APPLIED, &id, &())?;
    tell(ctx, None)
}

/// Keep replacements of existing rules as a pair for the policy engine. Additional
/// denies already have their own per-device counters, including their explicit lifts.
pub(crate) fn edited(
    ctx: &Ctx<'_>,
    before: &ConsentManifest,
    after: &ConsentManifest,
) -> Result<()> {
    if before.rules.iter().all(|rule| after.rules.contains(rule)) {
        return Ok(());
    }
    let edit = Change::Edit(before.clone(), after.clone());
    let id = rtk_proto::tagged_digest("ratatoskr.sdk.consent-edit", &edit)?;
    ctx.tx.put(EDITS, &id, &edit)?;
    ctx.tx.put(APPLIED, &id, &())
}

/// A newly linked device can get the restriction before the signed base. Apply
/// only once, and only through the same narrowing checks as a local device.
fn apply_edits(ctx: &Ctx<'_>, state: Option<&IdentityState>) -> Result<()> {
    let mut pending = Vec::new();
    for (id, edit) in ctx.tx.scan::<Change>(EDITS, &[])? {
        if !ctx.tx.exists(APPLIED, &id)? {
            let version = match &edit {
                Change::Edit(base, _) => base.version,
                Change::Reissue(statement) => statement
                    .statement
                    .body
                    .next_manifest()
                    .and_then(|m| m.base_version)
                    .unwrap_or(0),
                _ => continue,
            };
            pending.push((version, id, edit));
        }
    }
    pending.sort_by_key(|(version, _, edit)| (*version, matches!(edit, Change::Reissue(_))));
    for (_, id, edit) in pending {
        if let Change::Reissue(statement) = &edit {
            if let Some(set) = state.and_then(|state| state.controller_set.as_ref())
                && let Ok(true) = crate::receive::verdict(crate::consent_review::repeat_issue(
                    ctx, set, statement,
                ))?
            {
                ctx.tx.put(APPLIED, &id, &())?;
            }
            continue;
        }
        let Change::Edit(mut base, next) = edit else {
            continue;
        };
        let Some(held) = crate::ops::consent_config(ctx.tx)?.0 else {
            break;
        };
        crate::consent_review::align_expiries(&mut base, &held);
        let mut local = held.clone();
        local.base_version = Some(base.version);
        local.version = base.version.saturating_add(1);
        let Ok(mut merged) = rtk_policy::merge_narrowings(&base, &local, &next) else {
            continue;
        };
        if held.rules != merged.rules {
            merged.base_version = Some(held.version);
            merged.version = held
                .version
                .checked_add(1)
                .ok_or(rtk_types::Outcome::CasConflict)?;
            merged.issued_at = ctx.now;
            rtk_policy::validate_narrowing(&held, &merged)?;
            crate::consent_review::install_edit(ctx, &held, &merged)?;
            note!(
                Change,
                Step::Consent,
                "merged a device narrowing with local restrictions",
                from = held.version,
                to = merged.version
            );
        }
        ctx.tx.put(APPLIED, &id, &())?;
    }
    Ok(())
}

const BLOCKS: &str = "consent-blocks";
/// How many go into one message.
const IN_ONE: usize = 64;

/// One device's decision to refuse a principal something, and what became of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Block {
    rule: ConsentRule,
    /// Absent for denials older than the decision record.
    by: Option<DeviceId>,
    /// How often that device decided it.
    count: u64,
    /// The last entry of its identity journal that the device knew then. Only a later statement lifts
    /// the block.
    after: u64,
    /// The digests of the controllers' statements that lift this decision.
    lifted: BTreeSet<[u8; 32]>,
}

impl Block {
    fn new(rule: ConsentRule, by: Option<DeviceId>) -> Self {
        Self {
            rule,
            by,
            count: 1,
            after: 0,
            lifted: BTreeSet::new(),
        }
    }

    fn key(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.sdk.block",
            &(&self.rule, &self.by),
        )?)
    }

    /// This decision after `heard`, another word about it, in whatever order words arrive.
    fn merged(mut self, heard: Self) -> Self {
        match heard.count.cmp(&self.count) {
            std::cmp::Ordering::Greater => {
                self.count = heard.count;
                self.lifted = heard.lifted;
            }
            std::cmp::Ordering::Equal => self.lifted.extend(heard.lifted),
            std::cmp::Ordering::Less => {}
        }
        // No device makes a statement lift what was blocked after it.
        self.after = self.after.max(heard.after);
        self
    }

    /// Whether a statement that lifts it took effect, as `state` has it.
    fn is_lifted(&self, state: &IdentityState) -> bool {
        state.statements.iter().any(|record| {
            self.lifted.contains(&record.digest)
                && record.position > self.after
                && matches!(record.state, StatementState::Applied { .. })
                && removes(&record.statement.statement.body, &self.rule)
        })
    }
}

fn removes(body: &ControllerStatementBody, rule: &ConsentRule) -> bool {
    body.next_manifest()
        .is_some_and(|next| !next.rules.contains(rule))
        || matches!(body.opened(), ControllerStatementBody::BridgeOptIn { target, space, .. }
            if rule.bridge() == Some(target) && crate::consent_review::answers_withdrawal(rule, *space))
}

fn refusal(rule: &ConsentRule) -> bool {
    rule.decision() == ConsentDecision::Deny
}

/// Whether `rule` refuses one principal something. What others may derive is decided in each space
/// ([`crate::derivation`]), and a bridge by its own opt-in.
pub(crate) fn is_block(rule: &ConsentRule) -> bool {
    matches!(rule.subject(), ConsentSubject::Principal(_))
        && rule.decision() == ConsentDecision::Deny
        && rule.action() != ConsentAction::Derivatives
        && rule.bridge().is_none()
}

/// Every decision this device goes by, together with the others about the same rule. Those from before
/// it kept a record of them are included.
fn all(ctx: &Ctx<'_>) -> Result<BTreeMap<Vec<u8>, Vec<Block>>> {
    let mut known: BTreeMap<_, Vec<Block>> = BTreeMap::new();
    for (_, block) in ctx.tx.scan::<Block>(BLOCKS, &[])? {
        let rule = rtk_codec::to_vec(&block.rule)?;
        known.entry(rule).or_default().push(block);
    }
    for rule in crate::consent_review::denials(ctx)? {
        if refusal(&rule) {
            known
                .entry(rtk_codec::to_vec(&rule)?)
                .or_insert_with(|| vec![Block::new(rule, None)]);
        }
    }
    Ok(known)
}

/// A backup can carry the order of a refusal, never evidence for lifting one (§7.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Refusal {
    rule: ConsentRule,
    by: DeviceId,
    count: u64,
    after: u64,
}

pub(crate) fn backup(ctx: &Ctx<'_>) -> Result<Vec<Refusal>> {
    Ok(all(ctx)?
        .into_values()
        .flatten()
        .filter_map(|block| {
            if !block.lifted.is_empty() {
                return None;
            }
            Some(Refusal {
                rule: block.rule,
                by: block.by?,
                count: block.count,
                after: block.after,
            })
        })
        .collect())
}

pub(crate) fn restore(
    ctx: &Ctx<'_>,
    saved: Vec<Refusal>,
    manifest: &ConsentManifest,
    current: &ConsentManifest,
) -> Result<bool> {
    let mut uncertain: Vec<_> = manifest
        .rules
        .iter()
        .filter(|rule| refusal(rule) && current.rules.contains(rule))
        .cloned()
        .collect();
    let mut changed = false;
    for refusal in saved {
        if !self::refusal(&refusal.rule)
            || !manifest.rules.contains(&refusal.rule)
            || !current.rules.contains(&refusal.rule)
        {
            continue;
        }
        uncertain.retain(|rule| rule != &refusal.rule);
        let mut block = Block::new(refusal.rule, Some(refusal.by));
        block.count = refusal.count;
        block.after = refusal.after;
        changed |= remember(ctx, block)?;
    }
    // Older backups have no ordering evidence. Count their restrictions as fresh local
    // decisions so a lift for an earlier decision cannot erase them.
    decided(ctx, &uncertain)?;
    Ok(changed || !uncertain.is_empty())
}

fn remember(ctx: &Ctx<'_>, heard: Block) -> Result<bool> {
    let key = heard.key()?;
    let held: Option<Block> = ctx.tx.get(BLOCKS, &key)?;
    let block = match held.clone() {
        Some(held) => held.merged(heard),
        None => heard,
    };
    if held.as_ref() == Some(&block) {
        return Ok(false);
    }
    ctx.tx.put(BLOCKS, &key, &block)?;
    Ok(true)
}

/// This device decided to refuse what `rules` say, for the first time or once more.
pub(crate) fn decided(ctx: &Ctx<'_>, rules: &[ConsentRule]) -> Result<()> {
    let after = crate::identity_journal::last_position(ctx)?;
    for rule in rules.iter().filter(|rule| refusal(rule)) {
        let mut block = Block::new(rule.clone(), Some(ctx.inner.device));
        let key = block.key()?;
        if let Some(held) = ctx.tx.get::<Block>(BLOCKS, &key)? {
            block.count = held.count.saturating_add(1);
        }
        block.after = after;
        ctx.tx.put(BLOCKS, &key, &block)?;
    }
    Ok(())
}

/// Whether whoever made `next` from a version of this device had `rule` before them there. Only a
/// controller that saw a denial removes it (§12.9), and one of another device can have arrived since.
pub(crate) fn seen(ctx: &Ctx<'_>, next: &ConsentManifest, rule: &ConsentRule) -> Result<bool> {
    let mut versions = crate::identity_bindings::replaced_manifests(ctx)?;
    versions.extend(crate::ops::consent_config(ctx.tx)?.0);
    let made_from = versions
        .iter()
        .rev()
        .find(|version| Some(version.version) == next.base_version);
    Ok(made_from.is_some_and(|version| version.rules.contains(rule)))
}

/// The statement `digest` is about to be journaled from this device and puts `body` in force: say of
/// each decision known here that it leaves out that it lifts it.
pub(crate) fn lifts(
    ctx: &mut Ctx<'_>,
    digest: [u8; 32],
    body: &ControllerStatementBody,
) -> Result<()> {
    let next = body.next_manifest();
    let denied = crate::consent_review::denials(ctx)?;
    let mut changed = false;
    for mut block in all(ctx)?.into_values().flatten() {
        if denied.contains(&block.rule)
            && removes(body, &block.rule)
            && match next {
                Some(next) => seen(ctx, next, &block.rule)?,
                None => true,
            }
            && block.lifted.insert(digest)
        {
            ctx.tx.put(BLOCKS, &block.key()?, &block)?;
            changed = true;
        }
    }
    if changed {
        tell(ctx, None)?;
    }
    Ok(())
}

/// At installation of a local statement, fold its own lifts into that
/// version. A block made again while the statement waited has a new
/// count and no longer names the statement.
pub(crate) fn lifted_by(ctx: &Ctx<'_>, digest: [u8; 32]) -> Result<Vec<ConsentRule>> {
    Ok(all(ctx)?
        .into_values()
        .filter_map(|blocks| {
            if blocks.iter().all(|b| b.lifted.contains(&digest)) {
                blocks.into_iter().next().map(|b| b.rule)
            } else {
                None
            }
        })
        .collect())
}

/// Bring what this device refuses in line with the blocks it knows. Without `state`, this principal's
/// identity as its journal has it, only what stands for certain counts.
pub(crate) fn settle(ctx: &Ctx<'_>, state: Option<&IdentityState>) -> Result<()> {
    let (mut standing, mut lifted) = (Vec::new(), Vec::new());
    for decisions in all(ctx)?.into_values() {
        let stands = decisions.iter().any(|block| match state {
            Some(state) => !block.is_lifted(state),
            None => block.lifted.is_empty(),
        });
        let rule = decisions.into_iter().next().map(|block| block.rule);
        if stands {
            standing.extend(rule);
        } else if state.is_some() {
            lifted.extend(rule);
        }
    }
    let signed = match state {
        Some(state) if !lifted.is_empty() => crate::identity_journal::signed_manifest(ctx, state)?,
        _ => None,
    };
    apply_edits(ctx, state)?;
    crate::consent_review::take_blocks(ctx, &standing, &lifted, signed)?;
    if let Some(state) = state {
        reconcile_recovery(ctx, state)?;
    }
    Ok(())
}

/// Whether `record` is a note-to-self that another device of this principal is in as well. A paste is
/// a solo space too, and only its author's one device is in it.
pub(crate) fn is_shared(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<bool> {
    if record.policy.kind != SpaceKind::Solo || !record.is_operational() {
        return Ok(false);
    }
    let own = ctx.inner.device;
    let devices = crate::space::shown_roster(ctx, record.space)?;
    Ok(devices.iter().any(|member| member.device != own))
}

/// Say to this principal's other devices which blocks there are, but not in `heard_in`.
pub(crate) fn tell(ctx: &mut Ctx<'_>, heard_in: Option<SpaceId>) -> Result<()> {
    for record in crate::space::all(ctx.tx)? {
        if Some(record.space) != heard_in {
            pass_on(ctx, record.space)?;
        }
    }
    Ok(())
}

/// Say in `space`, if it is a shared note-to-self, which blocks there are. A block holds on this
/// device whatever becomes of the word about it, which the next one repeats.
pub(crate) fn pass_on(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    if !is_shared(ctx, &record)? {
        return Ok(());
    }
    let mut changes: Vec<_> = ctx
        .tx
        .scan::<Change>(EDITS, &[])?
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    for (target, sender, device, count) in crate::mention::stops(ctx)? {
        changes.push(Change::Stop(target, sender, device, count));
    }
    changes.extend(crate::quiet_hours::shared(ctx)?.map(Change::Hours));
    for change in changes {
        let payload = Payload::Control(ControlPayload::Domain {
            name: CHANGES_CONTROL.into(),
            body: rtk_codec::to_vec(&change)?,
        });
        let queued =
            crate::outbox::queue(ctx, crate::Compose::new(space, record.main_thread, payload));
        if let Err(outcome) = crate::receive::verdict(queued)? {
            note!(
                Warn,
                Step::Consent,
                "could not queue a private device update",
                space,
                outcome
            );
        }
    }
    let blocks: Vec<_> = all(ctx)?.into_values().flatten().collect();
    for blocks in blocks.chunks(IN_ONE) {
        let said = crate::outbox::queue(
            ctx,
            crate::Compose::new(
                space,
                record.main_thread,
                Payload::Control(ControlPayload::Domain {
                    name: CONTROL.into(),
                    body: rtk_codec::to_vec(&blocks)?,
                }),
            ),
        );
        if let Err(outcome) = crate::receive::verdict(said)? {
            note!(
                Warn,
                Step::Consent,
                "this principal's other devices were not told of its blocks",
                space,
                blocks = blocks.len(),
                outcome
            );
        }
    }
    Ok(())
}

/// Take in what another device of this principal said in `record`'s space.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    let me = ctx.principal()?;
    if record.policy.kind != SpaceKind::Solo || sender != me {
        return Err(rtk_types::Outcome::PolicyDenied.into());
    }
    let mut news = false;
    if name == CHANGES_CONTROL {
        let change: Change = rtk_codec::from_slice(bytes)?;
        news = match &change {
            Change::Hours(hours) => crate::quiet_hours::hear(ctx, *hours)?,
            Change::Stop(space, sender, device, count) => {
                crate::mention::hear_stop(ctx, *space, *sender, *device, *count)?
            }
            Change::Reissue(statement) => {
                let id = rtk_proto::tagged_digest("ratatoskr.sdk.consent-edit", &change)?;
                if ctx.tx.exists(EDITS, &id)? {
                    return Ok(());
                }
                if statement.statement.principal != me
                    || !matches!(statement.statement.body.opened(), ControllerStatementBody::ConsentReplace(next) if next.principal == me && next.base_version.is_some())
                {
                    return Err(rtk_types::Outcome::PolicyDenied.into());
                }
                crate::governance::require_use_threshold(ctx, statement)?;
                ctx.tx.put(EDITS, &id, &change)?;
                true
            }
            Change::Edit(base, next) => {
                if base.principal != me {
                    return Err(rtk_types::Outcome::PolicyDenied.into());
                }
                let id = rtk_proto::tagged_digest("ratatoskr.sdk.consent-edit", &change)?;
                if ctx.tx.exists(EDITS, &id)? {
                    return Ok(());
                }
                rtk_policy::validate_narrowing(base, next)?;
                ctx.tx.put(EDITS, &id, &change)?;
                true
            }
        };
    } else {
        for heard in rtk_codec::from_slice::<Vec<Block>>(bytes)? {
            if !refusal(&heard.rule) {
                continue;
            }
            news |= remember(ctx, heard)?;
        }
    }
    if !news {
        return Ok(());
    }
    // What stands holds at once, whether or not the journal can be read now.
    settle(ctx, None)?;
    if let Err(outcome) = crate::receive::verdict(crate::identity_journal::settle(ctx))? {
        note!(
            Warn,
            Step::Consent,
            "whether a block was lifted is decided later",
            space = record.space,
            outcome
        );
    }
    // What waits here from somebody who is blocked now is declined, as on the device that blocked.
    if let Err(outcome) = crate::receive::verdict(crate::space::reconsider_airlock(ctx))? {
        note!(
            Warn,
            Step::Consent,
            "what waits in the airlock could not be decided again",
            space = record.space,
            outcome
        );
    }
    tell(ctx, Some(record.space))
}

impl Endpoint {
    /// Refuse once more what this device refuses already. A statement of the controllers that was made
    /// before, and that may still be waiting out its objection window, does not lift that.
    pub async fn block_again(&self, rules: Vec<ConsentRule>) -> Result<()> {
        self.run_changed(move |ctx| {
            decided(ctx, &rules)?;
            settle(ctx, None)?;
            tell(ctx, None)
        })
        .await
    }

    /// The other devices of this principal that hear nothing of its blocks from this one, because no
    /// note-to-self holds both.
    pub async fn devices_without_blocks(&self) -> Result<Vec<DeviceId>> {
        self.run(|ctx| {
            let Some(facts) = crate::facts::load(ctx.tx, ctx.principal()?)? else {
                return Ok(Vec::new());
            };
            let mut reached = BTreeSet::from([ctx.inner.device]);
            for record in crate::space::all(ctx.tx)? {
                if is_shared(ctx, &record)? {
                    let devices = crate::space::shown_roster(ctx, record.space)?;
                    reached.extend(devices.iter().map(|member| member.device));
                }
            }
            let devices = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            let devices = devices.active_devices();
            Ok(devices.filter(|device| !reached.contains(device)).collect())
        })
        .await
    }
}
