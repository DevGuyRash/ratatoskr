//! Closing a space (PRD §8.4 `on-space-close`, §8.6).
//!
//! The close statement is the signed header of a control message whose state change is
//! `CloseSpace`. The sequencer acts on the header, so every member does too: whether the space is
//! closed never depends on whether a member could read the sealed body.
//!
//! Who may close follows the space's shape. An administrator closes a general space. A locked
//! space has no administrator (§6.11), so either of its parties closes it. A note-to-self space is
//! where its owner's notes, pastes and own secrets live, and is not closed.
//!
//! A closed space takes nothing new: queued sends fail, a call in it ends, nobody is admitted,
//! links to it stop, its secrets are not used, and bridges, hooks and agents stop acting in it. Its members stay on the
//! roster and keep what they hold under the space's retention policy. They can read, search,
//! export, report and burn it, and record the outcome of an effect that was already under way.
//! Messages that burn with the space burn now, or at the floor when their sender chose
//! `hide-until-floor`. Nothing reopens a closed space.
use rtk_proto::{
    Audience, ControlPayload, HeaderBurnClass, Payload, SignedAnnotation, SignedHeader, StateChange,
};
use rtk_types::{Generation, HeaderDigest, Kind, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, Endpoint};
use crate::outbox::{self, Compose, EntryState, OutboxId};
use crate::space::{self, SpaceRecord, SpaceState};
use crate::store::Tx;
use crate::{Result, SpaceKind};

/// The sealed body beside the statement. It says nothing the header does not.
pub(crate) const CONTROL: &str = "rtk-sdk.space-close";
const CLOSURE: &str = "space-closure";
/// A close statement that came with the deletions of a space whose log the broker lost a part of.
const PROOF: &str = "space-closure-proof";
const OUTGOING: &str = "outgoing-space-close";

/// The sequenced statement that closed a space, kept to check the burns it authorizes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Closure {
    pub header: SignedHeader,
    pub annotation: SignedAnnotation,
    pub closer: PrincipalId,
}
impl Closure {
    pub(crate) fn statement(&self) -> HeaderDigest {
        self.annotation.statement.header_digest
    }
    pub(crate) fn at(&self) -> Timestamp {
        self.annotation.statement.delivered_at
    }
}

/// Who closed a space, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceClosure {
    pub closer: PrincipalId,
    pub at: Timestamp,
    /// Where its close statement was sequenced.
    pub seq: Seq,
}

pub(crate) fn load(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Closure>> {
    tx.get(CLOSURE, space.as_bytes())
}

/// The statement that the burns with `space` follow from.
pub(crate) fn proof(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Closure>> {
    match load(tx, space)? {
        Some(closure) => Ok(Some(closure)),
        None => tx.get(PROOF, space.as_bytes()),
    }
}

/// Keep a close statement that stood in the part of the log the broker lost (§19), to check the
/// burns it authorizes. The space itself is held as the broker's loss, and not closed by this: the
/// log may come back.
pub(crate) fn prove(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
) -> Result<()> {
    let device = header.statement.sender_device;
    if header.statement.space != space
        || annotation.statement.space != space
        || annotation.statement.header_digest != header.digest()?
    {
        return Err(Outcome::Malformed.into());
    }
    let Some(sender) = crate::facts::sender(ctx.tx, header)? else {
        return Ok(());
    };
    if is_statement(header)
        && crate::receive::sender_signed(ctx, header, sender, device, None)?
        && let Some(closure) = checked(ctx, annotation, header, sender)?
    {
        ctx.tx.put(PROOF, space.as_bytes(), &closure)?;
    }
    Ok(())
}

/// The closure by `header`, if its `sender` may close the space.
fn checked(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    sender: PrincipalId,
) -> Result<Option<Closure>> {
    let space = header.statement.space;
    let annotated = crate::sequencer::verify_item(ctx, annotation)?;
    let record = space::load(ctx.tx, space)?;
    if !may_close(&record, sender, annotated.delivered_at) {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Policy,
            "a member without the right to it sent a close statement",
            space,
            sender
        );
        return Ok(None);
    }
    Ok(Some(Closure {
        header: header.clone(),
        annotation: annotation.clone(),
        closer: sender,
    }))
}

/// Who closed `space` and when, once it is closed.
pub(crate) fn view(tx: &Tx<'_>, space: SpaceId) -> Result<Option<SpaceClosure>> {
    Ok(load(tx, space)?.map(|closure| SpaceClosure {
        closer: closure.closer,
        at: closure.at(),
        seq: closure.annotation.statement.seq,
    }))
}

fn may_close(record: &SpaceRecord, principal: PrincipalId, at: Timestamp) -> bool {
    match record.policy.kind {
        SpaceKind::Group => record.policy.holds_at(principal, "space:admin", at),
        SpaceKind::Solo => false,
        _ => record.policy.holds_at(principal, "send", at),
    }
}

/// Whether `header` is a close statement (the form the sequencer requires of one).
fn is_statement(header: &SignedHeader) -> bool {
    let header = &header.statement;
    header.claimed_state_change == Some(StateChange::CloseSpace)
        && header.kind == Kind::Control
        && header.audience == Audience::ThreadSubscribers
        && header.burn_class == HeaderBurnClass::default()
}

/// Whether `header` and `payload` are a close and nothing else: the statement says everything, and
/// nothing about the payload makes it void.
pub(crate) fn closes(header: &SignedHeader, payload: &Payload) -> bool {
    is_statement(header)
        && matches!(payload, Payload::Control(ControlPayload::Domain { name, .. }) if name == CONTROL)
}

/// Close the space if the sequenced item `header` is a statement of a member that may. The caller
/// has authenticated the header as `sender`'s.
pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    sender: PrincipalId,
) -> Result<()> {
    if !is_statement(header) {
        return Ok(());
    }
    let space = header.statement.space;
    if space::load(ctx.tx, space)?.state == SpaceState::Removed || load(ctx.tx, space)?.is_some() {
        return Ok(());
    }
    let Some(closure) = checked(ctx, annotation, header, sender)? else {
        return Ok(());
    };
    ctx.tx.put(CLOSURE, space.as_bytes(), &closure)?;
    outbox::cancel_space_sends(ctx, space)?;
    finish(ctx, space)
}

/// Both a sequenced close and a verified fresh opening end calls and
/// disable further sends. Only a verified succession can archive a fork.
pub(crate) fn finish(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let mut record = space::load(ctx.tx, space)?;
    if record.state != SpaceState::Contradicted || crate::succession::retired(ctx.tx, space)? {
        record.state = SpaceState::Closed;
        space::store(ctx.tx, &record)?;
    }
    #[cfg(feature = "calls")]
    crate::calls::space_closed(ctx, space)?;
    Ok(())
}

impl Endpoint {
    /// Queue the signed close statement of `space`. The space closes when the broker sequences
    /// it, after everything this device queued there before. Asking again returns the same entry
    /// while it is on its way.
    pub async fn close_space(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if let Some(id) = ctx.tx.get::<OutboxId>(OUTGOING, space.as_bytes())?
                && outbox::load(ctx.tx, id)?
                    .is_some_and(|entry| !matches!(entry.state, EntryState::Failed(_)))
            {
                return Ok(id);
            }
            space::require_sendable(&record)?;
            if !may_close(&record, ctx.principal()?, ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            let mut compose = Compose::new(
                space,
                record.main_thread,
                Payload::Control(ControlPayload::Domain {
                    name: CONTROL.into(),
                    body: rtk_codec::to_vec(&())?,
                }),
            );
            compose.burn = Some(HeaderBurnClass::default());
            compose.state_change = Some((StateChange::CloseSpace, Generation(0)));
            let id = outbox::queue(ctx, compose)?;
            ctx.tx.put(OUTGOING, space.as_bytes(), &id)?;
            Ok(id)
        })
        .await
    }
}
