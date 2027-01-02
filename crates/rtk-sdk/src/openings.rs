//! What this person's sealed consent statements say, on every device of theirs (PRD §12.9, §3.3).
//!
//! The identity journal is served to everybody who shares a space with the person, so a statement about
//! their consent stands there as a commitment alone. Its opening, which says what was decided, travels
//! apart from it: sealed into the note-to-self (§6.11), which nobody but this principal's own devices
//! can read, with a device that is linked by hand, and in a backup.
//!
//! An opening needs no signature of its own. It counts for the one statement whose commitment it fits,
//! and the controllers signed that. One that fits none does nothing, and stands in nobody's way.
//!
//! A device that reads a statement in the journal and has no opening for it asks the others for it.
//! Until it gets one, nothing that was decided after that statement takes effect there: the device
//! stays at what it knew, and refuses what it refused.
use rtk_env::log::{Step, note};
use rtk_identity::{IdentityState, StatementState};
use rtk_proto::{
    ConsentOpening, ControlPayload, ControllerStatementBody, Payload, SignedControllerStatement,
};
use rtk_types::{DurationMs, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::space::SpaceRecord;
use crate::store::{Tx, kind};
use crate::{Endpoint, Result};

/// The control that carries openings, and the question for one, between this principal's devices.
pub(crate) const CONTROL: &str = "rtk-sdk.consent-openings/1";
const OPENINGS: &str = "consent-openings";
/// When a commitment was last asked about in a space.
const ASKED: &str = "consent-openings-asked";
/// How long a question waits for its answer before it is asked again.
const ASK_AGAIN: DurationMs = DurationMs::from_days(1);
/// How many commitments one question names.
const IN_ONE: usize = 64;

#[derive(Serialize, Deserialize)]
enum Word {
    /// What one statement says.
    Opening(ConsentOpening),
    /// The commitments that the asking device cannot open.
    Wanted(Vec<[u8; 32]>),
}

/// The commitment of a sealed consent whose opening is not beside it.
fn closed(statement: &SignedControllerStatement) -> Option<[u8; 32]> {
    match &statement.statement.body {
        ControllerStatementBody::ConsentSealed(sealed) if sealed.opening().is_none() => {
            Some(sealed.commitment())
        }
        _ => None,
    }
}

/// Put what this device knows of a sealed `statement` beside it.
pub(crate) fn attach(tx: &Tx<'_>, statement: &mut SignedControllerStatement) -> Result<()> {
    if let Some(commitment) = closed(statement)
        && let Some(opening) = tx.get::<ConsentOpening>(OPENINGS, &commitment)?
        && let ControllerStatementBody::ConsentSealed(sealed) = &mut statement.statement.body
    {
        sealed.open(opening);
    }
    Ok(())
}

/// Keep `opening`; `true` when it was new here.
fn keep(ctx: &Ctx<'_>, opening: &ConsentOpening) -> Result<bool> {
    let commitment = opening.commitment()?;
    if ctx.tx.exists(OPENINGS, &commitment)? {
        return Ok(false);
    }
    ctx.tx.put(OPENINGS, &commitment, opening)?;
    Ok(true)
}

/// Keep what `statement` says and tell this principal's other devices, before the journal shows them
/// that there is something to know.
pub(crate) fn learn(ctx: &mut Ctx<'_>, statement: &SignedControllerStatement) -> Result<()> {
    if let ControllerStatementBody::ConsentSealed(sealed) = &statement.statement.body
        && let Some(opening) = sealed.opening()
        && keep(ctx, opening)?
    {
        tell(ctx, None, opening)?;
    }
    Ok(())
}

/// The commitments of the statements that count, or may come to count, and that this device cannot
/// read.
pub(crate) fn missing(ctx: &Ctx<'_>, state: &IdentityState) -> Result<Vec<[u8; 32]>> {
    let mut missing = Vec::new();
    let (standing, _) = crate::identity_journal::resets(ctx, state)?;
    for record in &state.statements {
        let counts = match &record.state {
            StatementState::Pending(_) => true,
            StatementState::Applied { .. } => {
                record.position > standing
                    && !ctx.tx.exists(kind::IDENTITY_EFFECT, &record.digest)?
            }
            _ => false,
        };
        if counts {
            missing.extend(closed(&record.statement));
        }
    }
    Ok(missing)
}

fn say(ctx: &mut Ctx<'_>, record: &SpaceRecord, word: &Word) -> Result<()> {
    let said = crate::outbox::queue(
        ctx,
        crate::Compose::new(
            record.space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body: rtk_codec::to_vec(word)?,
            }),
        ),
    );
    if let Err(outcome) = crate::receive::verdict(said)? {
        note!(
            Warn,
            Step::Consent,
            "this principal's other devices were not told of a consent statement",
            space = record.space,
            outcome
        );
    }
    Ok(())
}

/// Say what a statement says in every shared note-to-self but `heard_in`.
fn tell(ctx: &mut Ctx<'_>, heard_in: Option<SpaceId>, opening: &ConsentOpening) -> Result<()> {
    let word = Word::Opening(opening.clone());
    for record in crate::space::all(ctx.tx)? {
        if Some(record.space) != heard_in && crate::blocks::is_shared(ctx, &record)? {
            say(ctx, &record, &word)?;
        }
    }
    Ok(())
}

/// Ask in every shared note-to-self for what this device cannot read in its own journal, as `state`
/// has it.
pub(crate) fn ask(ctx: &mut Ctx<'_>, state: &IdentityState) -> Result<()> {
    let missing = missing(ctx, state)?;
    if missing.is_empty() {
        return Ok(());
    }
    for record in crate::space::all(ctx.tx)? {
        if !crate::blocks::is_shared(ctx, &record)? {
            continue;
        }
        let mut wanted = Vec::new();
        for commitment in &missing {
            let key = [record.space.as_bytes().as_slice(), commitment].concat();
            let asked: Option<Timestamp> = ctx.tx.get(ASKED, &key)?;
            if asked.is_none_or(|at| ctx.now >= at.saturating_add(ASK_AGAIN)) {
                ctx.tx.put(ASKED, &key, &ctx.now)?;
                wanted.push(*commitment);
            }
        }
        for wanted in wanted.chunks(IN_ONE) {
            say(ctx, &record, &Word::Wanted(wanted.to_vec()))?;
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
    if record.policy.kind != crate::space::SpaceKind::Solo || sender != ctx.principal()? {
        return Err(Outcome::PolicyDenied.into());
    }
    match rtk_codec::from_slice::<Word>(bytes)? {
        Word::Opening(opening) => {
            if keep(ctx, &opening)? {
                settle(ctx)?;
                tell(ctx, Some(record.space), &opening)?;
            }
        }
        Word::Wanted(wanted) => {
            for commitment in wanted.into_iter().take(IN_ONE) {
                if let Some(opening) = ctx.tx.get::<ConsentOpening>(OPENINGS, &commitment)? {
                    say(ctx, record, &Word::Opening(opening))?;
                }
            }
        }
    }
    Ok(())
}

/// Put in force what can be read now.
fn settle(ctx: &mut Ctx<'_>) -> Result<()> {
    if let Err(outcome) = crate::receive::verdict(crate::identity_journal::settle(ctx))? {
        note!(
            Warn,
            Step::Consent,
            "what a consent statement says takes effect later",
            outcome
        );
    }
    if let Err(outcome) = crate::receive::verdict(crate::space::reconsider_airlock(ctx))? {
        note!(
            Warn,
            Step::Consent,
            "what waits in the airlock could not be decided again",
            outcome
        );
    }
    Ok(())
}

/// Everything this device can read of its principal's sealed statements.
pub(crate) fn all(ctx: &Ctx<'_>) -> Result<Vec<ConsentOpening>> {
    let held = ctx.tx.scan::<ConsentOpening>(OPENINGS, &[])?;
    Ok(held.into_iter().map(|(_, opening)| opening).collect())
}

/// Take on what another device of this principal, or a backup of one, could read.
pub(crate) fn take(ctx: &mut Ctx<'_>, openings: &[ConsentOpening]) -> Result<()> {
    let mut news = false;
    for opening in openings {
        if keep(ctx, opening)? {
            tell(ctx, None, opening)?;
            news = true;
        }
    }
    if news {
        settle(ctx)?;
    }
    Ok(())
}

impl Endpoint {
    /// What this principal's sealed consent statements say, for another device of the same principal
    /// that shares no note-to-self with this one. It names whom the person refuses: nobody else may
    /// read it.
    pub async fn consent_openings(&self) -> Result<Vec<ConsentOpening>> {
        self.run(|ctx| all(ctx)).await
    }

    /// Take on what [`Self::consent_openings`] gave on another device of this principal.
    pub async fn take_consent_openings(&self, openings: Vec<ConsentOpening>) -> Result<()> {
        self.run_changed(move |ctx| take(ctx, &openings)).await
    }
}
