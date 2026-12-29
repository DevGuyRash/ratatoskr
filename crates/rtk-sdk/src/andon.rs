//! Andon (§14.5): two controls kept separate. Pausing dispatch stops new work from starting;
//! stopping execution interrupts work already running. Each is scoped to the whole space or to
//! one principal's work in it, acts as a mandatory restriction (§12.1) and is outside consent
//! (§12.9): a member's recourse against it is to leave. A holder of `andon` raises or clears one
//! control with a sealed control message that names only that control, and every member merges
//! it into the controls it holds in sequence order. The merge happens at the members, not at
//! the sender, so a control issued before the sender has applied the previous one (by one holder
//! or by several) never overwrites it. `incident` pre-wires the right for every member.
//!
//! The first version of the message carried the sender's whole record for a scope under the name
//! `LEGACY_ANDON_CONTROL`. Such messages are still queued in outboxes, sequenced in logs and
//! carried in bundles, and they are mandatory restrictions as signed (§14.5): they keep their
//! meaning, the whole record replaces the held one at their place in sequence order, and new
//! controls are sent under their own version, `ANDON_CONTROL`.
//!
//! At this endpoint an andon in force for its principal (the space's, or its own) means: no
//! message starts automated work (`next_dispatch` passes the space by, an agent's explicit
//! dispatch is refused, nothing is consumed), no effect starts or continues, and under
//! `stop-execution` no tool call of work already running is authorized.

use rtk_proto::{AndonControl, ControlPayload, Payload};
use rtk_types::{MessageRef, Outcome, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::outbox::{self, Compose, OutboxId};
use crate::space;
use crate::store::{Tx, kind};

/// What an andon covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AndonScope {
    /// Every principal's work in the space.
    Space,
    /// One principal's work in the space.
    Principal(PrincipalId),
}

/// An andon's two controls; both off releases it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Andon {
    /// No new work starts.
    pub pause_dispatch: bool,
    /// Work already running is interrupted at its next boundary.
    pub stop_execution: bool,
}

impl Andon {
    /// Whether anything is held.
    pub fn engaged(self) -> bool {
        self.pause_dispatch || self.stop_execution
    }
}

/// The control that raises or clears one andon control: `(scope, control, raised)`.
pub(crate) const ANDON_CONTROL: &str = "rtk-sdk.andon/2";
/// The first version of the control: `(scope, andon)`, the sender's whole record for the scope.
pub(crate) const LEGACY_ANDON_CONTROL: &str = "rtk-sdk.andon";

fn key(space: SpaceId, scope: AndonScope) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    match scope {
        AndonScope::Space => key.push(0),
        AndonScope::Principal(principal) => {
            key.push(1);
            key.extend_from_slice(principal.as_bytes());
        }
    }
    key
}

/// Every andon in force in `space`, by its scope.
pub(crate) fn held(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeMap<AndonScope, Andon>> {
    tx.scan::<Andon>(kind::ANDON, space.as_bytes())?
        .into_iter()
        .map(|(key, andon)| {
            let scope = match key.get(16..) {
                Some([0]) => AndonScope::Space,
                Some([1, principal @ ..]) => {
                    let principal: [u8; 16] = crate::store::exact(principal, "andon key")?;
                    AndonScope::Principal(PrincipalId::from_bytes(principal))
                }
                _ => return Err(crate::store::undecodable("andon key")),
            };
            Ok((scope, andon))
        })
        .collect()
}

/// Make `andons` the ones in force in `space`.
pub(crate) fn replace(
    tx: &Tx<'_>,
    space: SpaceId,
    andons: &BTreeMap<AndonScope, Andon>,
) -> Result<()> {
    tx.delete_prefix(kind::ANDON, space.as_bytes())?;
    for (scope, andon) in andons.iter().filter(|(_, andon)| andon.engaged()) {
        tx.put(kind::ANDON, &key(space, *scope), andon)?;
    }
    Ok(())
}

/// Apply a sequenced andon control `name` from `sender`: only a holder of `andon` raises or
/// clears one; anything else is ignored. A current control is merged into the record this
/// endpoint holds, here and in sequence order, never carried as a whole record from the sender's
/// view of it; a legacy control replaces the held record, as it always did.
pub(crate) fn apply(
    ctx: &Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    name: &str,
    body: &[u8],
) -> Result<()> {
    let tx = ctx.tx;
    let record = space::load(tx, message.space)?;
    if !record.policy.holds_at(sender, "andon", ctx.now) {
        tracing::info!(target: "rtk_sdk", "ignored an andon from a principal without the right");
        return Ok(());
    }
    let mut kept = kept(tx, record.space)?;
    let (scope, andon) = if name == LEGACY_ANDON_CONTROL {
        let (scope, andon) = rtk_codec::from_slice::<(AndonScope, Andon)>(body)?;
        kept.remove(&scope);
        (scope, andon)
    } else {
        let (scope, control, raised): (AndonScope, AndonControl, bool) =
            rtk_codec::from_slice(body)?;
        let mut andon: Andon = tx
            .get(kind::ANDON, &key(record.space, scope))?
            .unwrap_or_default();
        // A change to one control says nothing about the other (§14.5).
        let known = kept.entry(scope).or_default();
        match control {
            AndonControl::PauseDispatch => {
                andon.pause_dispatch = raised;
                known.pause_dispatch = false;
            }
            AndonControl::StopExecution => {
                andon.stop_execution = raised;
                known.stop_execution = false;
            }
        }
        if !known.engaged() {
            kept.remove(&scope);
        }
        (scope, andon)
    };
    // Read in the log, a stop or its end is no longer one member's word.
    keep(tx, record.space, &kept)?;
    let key = key(record.space, scope);
    // Only a member's work can be stopped: one for anybody else would stay in the state for good.
    if let AndonScope::Principal(principal) = scope
        && !record.policy.rights.contains_key(&principal)
    {
        return tx.delete(kind::ANDON, &key);
    }
    tx.put(
        kind::TOOK_EFFECT,
        &crate::store::seq_key(message.space, message.seq),
        &(),
    )?;
    if andon.engaged() {
        tx.put(kind::ANDON, &key, &andon)
    } else {
        tx.delete(kind::ANDON, &key)
    }
}

/// The andon in force for `principal`'s work in `space`: the space's and its own, combined. Only
/// what was sequenced enters, so every member judges what the space's record carries alike. What
/// this device starts or carries out itself asks [`on_own_work`].
pub(crate) fn in_force(tx: &Tx<'_>, space: SpaceId, principal: PrincipalId) -> Result<Andon> {
    let mut combined = Andon::default();
    for scope in [AndonScope::Space, AndonScope::Principal(principal)] {
        if let Some(andon) = tx.get::<Andon>(kind::ANDON, &key(space, scope))? {
            combined.pause_dispatch |= andon.pause_dispatch;
            combined.stop_execution |= andon.stop_execution;
        }
    }
    Ok(combined)
}

/// The stops this device knew when it came back to a space, by space. One member handed it the state,
/// and nobody signs that a stop was lifted.
const KEPT: &str = "andon-kept";
/// Keep to `stops` in `space`, whatever the shared state says, until this is called again.
pub(crate) fn keep(tx: &Tx<'_>, space: SpaceId, stops: &BTreeMap<AndonScope, Andon>) -> Result<()> {
    if stops.is_empty() {
        tx.delete(KEPT, space.as_bytes())
    } else {
        tx.put(KEPT, space.as_bytes(), stops)
    }
}
fn kept(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeMap<AndonScope, Andon>> {
    Ok(tx.get(KEPT, space.as_bytes())?.unwrap_or_default())
}

/// Include stops retained through an earlier, still unconfirmed return.
pub(crate) fn known(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeMap<AndonScope, Andon>> {
    let mut stops = held(tx, space)?;
    for (scope, stop) in kept(tx, space)? {
        let known = stops.entry(scope).or_default();
        known.pause_dispatch |= stop.pause_dispatch;
        known.stop_execution |= stop.stop_execution;
    }
    Ok(stops)
}

/// Whether this device may be behind in `space`: it went on without what may have been a stop or have
/// taken a right, or was let in again because of that and nobody else confirmed the state yet, or
/// members lack a control that whoever let it in did not mention.
pub(crate) fn in_doubt(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(crate::missed::hole(ctx.tx, space)?.is_some()
        || crate::newcomer::returned_unconfirmed(ctx, space)?
        || crate::newcomer::doubted(ctx, space)?)
}
/// The andon on what this device itself starts or carries out in `space`: the one in force for its
/// principal with the stops it keeps to, and both controls while the device may be behind, or knows of a
/// later message than it came to. It says nothing about anybody else's work, and no shared event is judged by it.
pub(crate) fn on_own_work(ctx: &Ctx<'_>, space: SpaceId) -> Result<Andon> {
    if in_doubt(ctx, space)? || crate::receive::behind(ctx, space)? {
        return Ok(Andon {
            pause_dispatch: true,
            stop_execution: true,
        });
    }
    let me = ctx.principal()?;
    let mut combined = in_force(ctx.tx, space, me)?;
    for (scope, stop) in kept(ctx.tx, space)? {
        if [AndonScope::Space, AndonScope::Principal(me)].contains(&scope) {
            combined.pause_dispatch |= stop.pause_dispatch;
            combined.stop_execution |= stop.stop_execution;
        }
    }
    Ok(combined)
}
/// Whether this device's agents are held in `space` by what only this device knows: it may be behind,
/// or keeps to a stop that the member who let it in again does not know.
pub(crate) fn held_here(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(in_doubt(ctx, space)?
        || crate::receive::behind(ctx, space)?
        || !kept(ctx.tx, space)?.is_empty())
}

impl Endpoint {
    /// Raise `control` (or, with `raised` false, clear it) in `scope` of a space (§14.5). The
    /// message names only that control: members merge it into what they hold in sequence order,
    /// so it neither depends on nor overwrites another control, whether or not this endpoint has
    /// applied that one yet. Requires `andon`.
    pub async fn andon(
        &self,
        space: SpaceId,
        scope: AndonScope,
        control: AndonControl,
        raised: bool,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "andon", ctx.now) {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            outbox::queue(
                ctx,
                Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: ANDON_CONTROL.into(),
                        body: rtk_codec::to_vec(&(scope, control, raised))?,
                    }),
                ),
            )
        })
        .await
    }

    /// The andons in force in a space.
    pub async fn andons(&self, space: SpaceId) -> Result<Vec<(AndonScope, Andon)>> {
        self.run(move |ctx| Ok(held(ctx.tx, space)?.into_iter().collect()))
            .await
    }
}
