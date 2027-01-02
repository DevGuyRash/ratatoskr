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
use rtk_types::{HasOutcome, MessageRef, Outcome, PrincipalId, SpaceId};
use std::collections::{BTreeMap, BTreeSet};

use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::outbox::{self, Compose, OutboxId};
use crate::space;
use crate::store::{Tx, kind};
use serde::{Deserialize, Serialize};

pub(crate) use rtk_proto::custody::{ANDON_CONTROL, LEGACY_ANDON_CONTROL};
pub use rtk_proto::custody::{Andon, AndonScope};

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
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Policy,
            "ignored an andon from a principal without the right",
            space = message.space,
            seq = message.seq,
            sender
        );
        return Ok(());
    }
    if record.policy.succession.is_some() {
        crate::succession::past::keep(tx, &record)?;
    }
    let mut kept = kept(tx, record.space)?;
    let (scope, control, state) = rtk_proto::custody::change(name, body)?;
    // Its end may come in the same transaction, and then nobody reads it as in force.
    if state.stop_execution
        && control != Some(AndonControl::PauseDispatch)
        && [AndonScope::Space, AndonScope::Principal(ctx.principal()?)].contains(&scope)
    {
        let stops = own_stops(tx, record.space)?.saturating_add(1);
        tx.put(OWN_STOPS, record.space.as_bytes(), &stops)?;
    }
    let mut andon: Andon = tx
        .get(kind::ANDON, &key(record.space, scope))?
        .unwrap_or_default();
    andon.update(control, state);
    let known = kept.entry(scope).or_default();
    known.update(control, Andon::default());
    if !known.engaged() {
        kept.remove(&scope);
    }
    // Read in the log, a stop or its end is no longer one member's word.
    keep(tx, record.space, &kept)?;
    let key = key(record.space, scope);
    // Only the work of a member, or of somebody agreed who is still to enter, can be stopped: one for
    // anybody else would stay in the state for good.
    if let AndonScope::Principal(principal) = scope
        && !record.policy.concerns(principal)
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

/// How many stops of execution for this principal's work this device read in a space. A program that
/// ran when one was given ends, however soon the stop was lifted again.
const OWN_STOPS: &str = "andon-own-stops";
fn own_stops(tx: &Tx<'_>, space: SpaceId) -> Result<u64> {
    Ok(tx.get(OWN_STOPS, space.as_bytes())?.unwrap_or_default())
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
    raised_here(ctx, space)
}

/// The stops on this principal's work in `space` that this device heard of. Unlike [`on_own_work`],
/// being behind is none: it keeps work from starting, and ends nothing that runs.
pub(crate) fn raised_here(ctx: &Ctx<'_>, space: SpaceId) -> Result<Andon> {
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

/// Whom one command stops or lets go on (§14.5). Members read single controls: a role is resolved
/// here, when the command is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AndonTarget {
    /// The whole space.
    Space,
    /// These members.
    Principals(BTreeSet<PrincipalId>),
    /// Whoever holds this named role now.
    Role(String),
}

/// What this device last did with a control for a role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RoleStop {
    space: SpaceId,
    role: String,
    control: AndonControl,
    raised: bool,
    /// Everybody it was raised for.
    reached: BTreeSet<PrincipalId>,
    /// Those of them whose work was held one by one before. Lifting it for the role leaves them so.
    before: BTreeSet<PrincipalId>,
}

impl RoleStop {
    /// Whom it holds for the role alone.
    fn own(&self) -> impl Iterator<Item = PrincipalId> + '_ {
        self.reached.difference(&self.before).copied()
    }
}

/// The members who hold a role now and are not held by the control raised for it earlier (§14.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinedLater {
    pub role: String,
    pub control: AndonControl,
    pub principals: BTreeSet<PrincipalId>,
}

/// Per space, role and control: what this device raised for a role.
const ROLE_STOPS: &str = "andon-role";
fn role_key(space: SpaceId, role: &str, control: AndonControl) -> Vec<u8> {
    let control = match control {
        AndonControl::PauseDispatch => 0,
        AndonControl::StopExecution => 1,
    };
    [space.as_bytes(), [control].as_slice(), role.as_bytes()].concat()
}

fn raises(andon: Andon, control: AndonControl) -> bool {
    match control {
        AndonControl::PauseDispatch => andon.pause_dispatch,
        AndonControl::StopExecution => andon.stop_execution,
    }
}

/// The members whose own work `control` holds.
fn held_by(
    stops: &BTreeMap<AndonScope, Andon>,
    control: AndonControl,
) -> impl Iterator<Item = PrincipalId> + '_ {
    stops.iter().filter_map(move |(scope, andon)| match scope {
        AndonScope::Principal(principal) if raises(*andon, control) => Some(*principal),
        _ => None,
    })
}

/// Whom `control` goes to for `role`. Raised, that is whoever holds the role now. Lifted, whoever it
/// was raised for from here, though they may have left the role since; from another device, whoever
/// holds the role now. Lifted here once more, both, without those whose work was held one by one
/// when it was raised: that hold isn't the role's.
fn for_role(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
    role: &str,
    control: AndonControl,
    raised: bool,
) -> Result<BTreeSet<PrincipalId>> {
    let key = role_key(record.space, role, control);
    let earlier: Option<RoleStop> = ctx.tx.get(ROLE_STOPS, &key)?;
    if !raised && let Some(mut stop) = earlier.clone().filter(|stop| stop.raised) {
        stop.raised = false;
        ctx.tx.put(ROLE_STOPS, &key, &stop)?;
        return Ok(stop
            .own()
            .filter(|principal| record.policy.rights.contains_key(principal))
            .collect());
    }
    let mut holders = crate::governance::holders(ctx, record, role)?;
    if let Some(stop) = earlier.as_ref().filter(|_| !raised) {
        holders.extend(stop.own());
        holders.retain(|who| record.policy.rights.contains_key(who) && !stop.before.contains(who));
        return Ok(holders);
    }
    if holders.is_empty() {
        return Err(Outcome::TargetUnavailable.into());
    }
    if raised {
        let known = known(ctx.tx, record.space)?;
        // One that was lifted may not be back from the server yet, so it still reads as held.
        let own: BTreeSet<_> = earlier.iter().flat_map(RoleStop::own).collect();
        let mut stop = earlier
            .filter(|stop| stop.raised)
            .unwrap_or_else(|| RoleStop {
                space: record.space,
                role: role.to_owned(),
                control,
                raised,
                reached: BTreeSet::new(),
                before: BTreeSet::new(),
            });
        stop.before.extend(held_by(&known, control).filter(|held| {
            holders.contains(held) && !stop.reached.contains(held) && !own.contains(held)
        }));
        stop.reached.extend(&holders);
        ctx.tx.put(ROLE_STOPS, &key, &stop)?;
    }
    Ok(holders)
}

fn queue_change(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
    scope: AndonScope,
    control: AndonControl,
    raised: bool,
) -> Result<OutboxId> {
    outbox::queue(
        ctx,
        Compose::new(
            record.space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: ANDON_CONTROL.into(),
                body: rtk_codec::to_vec(&(scope, control, raised))?,
            }),
        ),
    )
}

/// The space as this device knows it, where its principal may raise and lift an andon.
fn commanded(ctx: &Ctx<'_>, space: SpaceId) -> Result<space::SpaceRecord> {
    let record = space::load(ctx.tx, space)?;
    if !record.policy.holds_at(ctx.principal()?, "andon", ctx.now) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    Ok(record)
}

impl Endpoint {
    /// Wait until a stop of execution covers this principal's work in one of `spaces` (§14.5), or one
    /// did since this was first polled, though it was lifted before this device read of either.
    /// Whoever keeps a program running for that work then ends it: a program that asks this device
    /// nothing meets no gate.
    pub async fn execution_stopped(&self, spaces: BTreeSet<SpaceId>) {
        let mut changes = self.changes();
        let mut before = None;
        loop {
            changes.borrow_and_update();
            let spaces = spaces.clone();
            let read = self
                .run(move |ctx| {
                    let (mut stopped, mut seen) = (false, 0_u64);
                    for space in spaces {
                        stopped |= raised_here(ctx, space)?.stop_execution;
                        seen = seen.saturating_add(own_stops(ctx.tx, space)?);
                    }
                    Ok((stopped, seen))
                })
                .await;
            match read {
                Ok((true, _)) => return,
                Ok((false, seen)) if seen > *before.get_or_insert(seen) => return,
                Ok((false, _)) => {
                    if changes.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                Err(error) => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Agent,
                        "whether work is stopped could not be read; it is read again",
                        outcome = error.outcome()
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    }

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
            let record = commanded(ctx, space)?;
            queue_change(ctx, &record, scope, control, raised)
        })
        .await
    }

    /// Raise or clear `control` for everybody `target` names, all of them or none, and say for whom.
    /// Each gets a control of their own, so every member judges it as any other (§14.5).
    pub async fn andon_for(
        &self,
        space: SpaceId,
        target: AndonTarget,
        control: AndonControl,
        raised: bool,
    ) -> Result<Vec<AndonScope>> {
        self.run_changed(move |ctx| {
            let record = commanded(ctx, space)?;
            let scopes: Vec<_> = match target {
                AndonTarget::Space => vec![AndonScope::Space],
                AndonTarget::Principals(principals) => {
                    // Nobody applies a stop of somebody whom the space doesn't concern.
                    if principals.is_empty()
                        || principals
                            .iter()
                            .any(|principal| !record.policy.concerns(*principal))
                    {
                        return Err(Outcome::TargetUnavailable.into());
                    }
                    principals.into_iter().map(AndonScope::Principal).collect()
                }
                AndonTarget::Role(role) => for_role(ctx, &record, &role, control, raised)?
                    .into_iter()
                    .map(AndonScope::Principal)
                    .collect(),
            };
            for scope in &scopes {
                queue_change(ctx, &record, *scope, control, raised)?;
            }
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Agent,
                "an andon was queued",
                space,
                raised,
                scopes = scopes.len()
            );
            Ok(scopes)
        })
        .await
    }

    /// Who came to a role after this device raised a control for it, and is not held by it. A role
    /// whose members were all let go on one by one is no longer held.
    pub async fn andons_joined_later(&self, space: SpaceId) -> Result<Vec<JoinedLater>> {
        self.run(move |ctx| {
            let stops = ctx
                .tx
                .scan::<RoleStop>(ROLE_STOPS, space.as_bytes())?
                .into_iter()
                .map(|(_, stop)| stop)
                .filter(|stop| stop.raised)
                .collect::<Vec<_>>();
            if stops.is_empty() {
                return Ok(Vec::new());
            }
            let record = space::load(ctx.tx, space)?;
            let known = known(ctx.tx, space)?;
            let mut later = Vec::new();
            for stop in stops {
                let held: BTreeSet<_> = held_by(&known, stop.control).collect();
                if held.is_disjoint(&stop.reached) {
                    continue;
                }
                let principals: BTreeSet<_> = crate::governance::holders(ctx, &record, &stop.role)?
                    .into_iter()
                    .filter(|member| !held.contains(member) && !stop.reached.contains(member))
                    .collect();
                if !principals.is_empty() {
                    later.push(JoinedLater {
                        role: stop.role,
                        control: stop.control,
                        principals,
                    });
                }
            }
            Ok(later)
        })
        .await
    }

    /// The andons in force in a space.
    pub async fn andons(&self, space: SpaceId) -> Result<Vec<(AndonScope, Andon)>> {
        self.run(move |ctx| Ok(held(ctx.tx, space)?.into_iter().collect()))
            .await
    }
}
