//! Andon (§14.5): two controls kept separate. Pausing dispatch stops new work from starting;
//! stopping execution interrupts work already running. Each is scoped to the whole space or to
//! one principal's work in it, acts as a mandatory restriction (§12.1) and is outside consent
//! (§12.9): a member's recourse against it is to leave. A holder of `andon` raises or clears one
//! control with a sealed control message that names only that control, and every member merges
//! it into the controls it holds in sequence order. The merge happens at the members, not at
//! the sender, so a control issued before the sender has applied the previous one (by one holder
//! or by several) never overwrites it. `incident` pre-wires the right for every member.
//!
//! At this endpoint an andon in force for its principal (the space's, or its own) means: no
//! message starts automated work (`next_dispatch` passes the space by, an agent's explicit
//! dispatch is refused, nothing is consumed), no effect starts or continues, and under
//! `stop-execution` no tool call of work already running is authorized.

use rtk_proto::{AndonControl, ControlPayload, Payload};
use rtk_types::{Outcome, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};

use crate::endpoint::Endpoint;
use crate::error::{Result, SdkError};
use crate::outbox::{self, Compose, OutboxId};
use crate::space::{self, SpaceRecord};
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

pub(crate) const ANDON_CONTROL: &str = "rtk-sdk.andon";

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

/// Apply a sequenced andon control from `sender` to the controls this endpoint holds: only a
/// holder of `andon` raises or clears one; anything else is ignored. The change is merged into
/// the held record here, in sequence order, never carried as a whole record from the sender's
/// view of it.
pub(crate) fn apply(
    tx: &Tx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    body: &[u8],
) -> Result<()> {
    if !record.policy.holds(sender, "andon") {
        tracing::info!(target: "rtk_sdk", "ignored an andon from a principal without the right");
        return Ok(());
    }
    let (scope, control, raised): (AndonScope, AndonControl, bool) = rtk_codec::from_slice(body)?;
    let key = key(record.space, scope);
    let mut andon: Andon = tx.get(kind::ANDON, &key)?.unwrap_or_default();
    match control {
        AndonControl::PauseDispatch => andon.pause_dispatch = raised,
        AndonControl::StopExecution => andon.stop_execution = raised,
    }
    if andon.engaged() {
        tx.put(kind::ANDON, &key, &andon)
    } else {
        tx.delete(kind::ANDON, &key)
    }
}

/// The andon in force for `principal`'s work in `space`: the space's and its own, combined.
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
            if !record.policy.holds(ctx.principal()?, "andon") {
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
        self.run(move |ctx| {
            let held: Vec<(Vec<u8>, Andon)> = ctx.tx.scan(kind::ANDON, space.as_bytes())?;
            let mut andons = Vec::new();
            for (key, andon) in held {
                let scope = match key.get(16..) {
                    Some([0]) => AndonScope::Space,
                    Some([1, principal @ ..]) => {
                        let principal: [u8; 16] = principal
                            .try_into()
                            .map_err(|_| SdkError::Invalid("andon key"))?;
                        AndonScope::Principal(PrincipalId::from_bytes(principal))
                    }
                    _ => return Err(SdkError::Invalid("andon key")),
                };
                andons.push((scope, andon));
            }
            Ok(andons)
        })
        .await
    }
}
