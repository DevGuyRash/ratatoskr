//! A person's blocks on every device of theirs (PRD §12.9 `consent:narrow`; "blocking is local").
//!
//! Each device keeps its own manifest and counts its versions by itself, so a block travels apart
//! from it: sealed into the note-to-self (§6.11), which nobody but this principal's own devices can
//! read. Neither the broker nor the blocked learns of it, and no other space carries anything. A
//! device that shares no note-to-self with the one that blocked hears nothing
//! ([`Endpoint::devices_without_blocks`]).
//!
//! What a device says there is every block it knows and not what changed. So one word makes good what
//! an earlier one lost, and a device that is let in later gets them all with its first one. For each
//! block the higher count holds, so an old word that comes late changes nothing.
//!
//! A block needs no controller. Lifting one does (§12.9 `consent:loosen`), so what is said there of a
//! lifted block only points to the controllers' statement: each device goes by its own copy of the
//! identity journal, and keeps the block until it has read there that the statement took effect.
use rtk_identity::{IdentityState, StatementState};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentSubject, ControlPayload,
    ControllerStatementBody, Payload,
};
use rtk_types::{DeviceId, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::endpoint::Ctx;
use crate::space::{SpaceKind, SpaceRecord};
use crate::{Endpoint, Result};

/// The control that carries this principal's blocks between its own devices.
pub(crate) const CONTROL: &str = "rtk-sdk.blocks/1";
const BLOCKS: &str = "consent-blocks";
/// How many go into one message.
const IN_ONE: usize = 64;

/// One denial of a principal, and what became of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Block {
    rule: ConsentRule,
    /// How often this principal decided about it.
    count: u64,
    /// The last entry of its identity journal that the blocking device knew. Only a later statement
    /// lifts the block.
    after: u64,
    /// The digest of the controllers' statement that lifts it.
    lifted: Option<[u8; 32]>,
}

impl Block {
    fn key(rule: &ConsentRule) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest("ratatoskr.sdk.block", rule)?)
    }

    /// What decides between two words about the same block. Of two decisions made at the same time
    /// the block stands.
    fn order(&self) -> (u64, bool, Option<[u8; 32]>, u64) {
        (self.count, self.lifted.is_none(), self.lifted, self.after)
    }

    /// Whether the statement that lifts it took effect, as `state` has it.
    fn is_lifted(&self, state: &IdentityState) -> bool {
        state.statements.iter().any(|record| {
            Some(record.digest) == self.lifted
                && record.position > self.after
                && matches!(record.state, StatementState::Applied { .. })
                && version(&record.statement.statement.body)
                    .is_some_and(|version| !version.rules.contains(&self.rule))
        })
    }
}

/// The version of the manifest a loosening or replacement puts in force.
fn version(body: &ControllerStatementBody) -> Option<&ConsentManifest> {
    match body {
        ControllerStatementBody::ConsentLoosen(version)
        | ControllerStatementBody::ConsentReplace(version) => Some(version),
        _ => None,
    }
}

/// Whether `rule` refuses one principal something. What others may derive is decided in each space
/// ([`crate::derivation`]), and a bridge by its own opt-in.
pub(crate) fn is_block(rule: &ConsentRule) -> bool {
    matches!(rule.subject(), ConsentSubject::Principal(_))
        && rule.decision() == ConsentDecision::Deny
        && rule.action() != ConsentAction::Derivatives
        && rule.bridge().is_none()
}

/// Every block this device knows, those from before it kept a record of them included.
fn all(ctx: &Ctx<'_>) -> Result<Vec<Block>> {
    let held = ctx.tx.scan::<Block>(BLOCKS, &[])?;
    let mut blocks: Vec<_> = held.into_iter().map(|(_, block)| block).collect();
    for rule in crate::consent_review::denials(ctx)? {
        if is_block(&rule) && !blocks.iter().any(|block| block.rule == rule) {
            blocks.push(Block {
                rule,
                count: 1,
                after: 0,
                lifted: None,
            });
        }
    }
    Ok(blocks)
}

/// This device added `rule` to what it refuses.
pub(crate) fn decided(ctx: &Ctx<'_>, rule: &ConsentRule) -> Result<()> {
    if !is_block(rule) {
        return Ok(());
    }
    let key = Block::key(rule)?;
    let held: Option<Block> = ctx.tx.get(BLOCKS, &key)?;
    let block = Block {
        rule: rule.clone(),
        count: held.map_or(0, |held| held.count).saturating_add(1),
        after: crate::identity_journal::last_position(ctx)?,
        lifted: None,
    };
    ctx.tx.put(BLOCKS, &key, &block)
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

/// The statement `digest` is about to be journaled from this device and puts `next` in force: say of
/// each block it leaves out that it lifts it.
pub(crate) fn lifts(
    ctx: &mut Ctx<'_>,
    digest: [u8; 32],
    body: &ControllerStatementBody,
) -> Result<()> {
    let Some(next) = version(body) else {
        return Ok(());
    };
    let denied = crate::consent_review::denials(ctx)?;
    let mut changed = false;
    for mut block in all(ctx)? {
        if !denied.contains(&block.rule)
            || next.rules.contains(&block.rule)
            || block.lifted == Some(digest)
            || !seen(ctx, next, &block.rule)?
        {
            continue;
        }
        block.count = block.count.saturating_add(1);
        block.lifted = Some(digest);
        ctx.tx.put(BLOCKS, &Block::key(&block.rule)?, &block)?;
        changed = true;
    }
    if changed {
        tell(ctx, None)?;
    }
    Ok(())
}

/// Bring what this device refuses in line with the blocks it knows. Without `state`, this principal's
/// identity as its journal has it, only what stands for certain counts.
pub(crate) fn settle(ctx: &Ctx<'_>, state: Option<&IdentityState>) -> Result<()> {
    let (mut standing, mut lifted) = (Vec::new(), Vec::new());
    for block in all(ctx)? {
        match state {
            _ if block.lifted.is_none() => standing.push(block.rule),
            Some(state) if block.is_lifted(state) => lifted.push(block.rule),
            Some(_) => standing.push(block.rule),
            None => {}
        }
    }
    crate::consent_review::take_blocks(ctx, &standing, &lifted)
}

/// Whether `record` is a note-to-self that another device of this principal is in as well. A paste is
/// a solo space too, and only its author's one device is in it.
fn is_shared(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<bool> {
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
    for blocks in all(ctx)?.chunks(IN_ONE) {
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
            tracing::warn!(target: "rtk_sdk", %outcome, "this principal's other devices were not told of its blocks");
        }
    }
    Ok(())
}

/// Take in what another device of this principal said in `record`'s space.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let me = ctx.principal()?;
    if record.policy.kind != SpaceKind::Solo || sender != me {
        return Err(rtk_types::Outcome::PolicyDenied.into());
    }
    let mut news = false;
    for mut block in rtk_codec::from_slice::<Vec<Block>>(bytes)? {
        if !is_block(&block.rule) || *block.rule.subject() == ConsentSubject::Principal(me) {
            continue;
        }
        let key = Block::key(&block.rule)?;
        let held: Option<Block> = ctx.tx.get(BLOCKS, &key)?;
        // No device makes a statement lift what was blocked after it.
        block.after = block.after.max(held.as_ref().map_or(0, |held| held.after));
        if held.is_none_or(|held| held.order() < block.order()) {
            ctx.tx.put(BLOCKS, &key, &block)?;
            news = true;
        }
    }
    if !news {
        return Ok(());
    }
    // What stands holds at once, whether or not the journal can be read now.
    settle(ctx, None)?;
    if let Err(outcome) = crate::receive::verdict(crate::identity_journal::settle(ctx))? {
        tracing::warn!(target: "rtk_sdk", %outcome, "whether a block was lifted is decided later");
    }
    // What waits here from somebody who is blocked now is declined, as on the device that blocked.
    if let Err(outcome) = crate::receive::verdict(crate::space::reconsider_airlock(ctx))? {
        tracing::warn!(target: "rtk_sdk", %outcome, "what waits in the airlock could not be decided again");
    }
    tell(ctx, Some(record.space))
}

impl Endpoint {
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
