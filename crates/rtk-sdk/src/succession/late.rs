//! A change that nobody had seen when the members went on without their old server's stores (PRD
//! §18.4). The quorum waits for nobody, so somebody who was away can still come with one. What it
//! takes away is taken in the new space too, by the ordinary governed changes of whoever may make
//! them. What it gives stays dropped.
//!
//! The list goes to every member of the new space as a sealed message. A change that its own signed
//! message proves ([`proof`]) counts without anybody's decision. The others are only the word of
//! whoever brought them, so they wait for an administrator. No change counts twice: an
//! administrator who takes a restriction back later is not overruled by a list that comes again.
//!
//! Whoever joined after the move has neither the old rules nor the old messages, so that device can
//! judge no list. A member who can tells it what still waits ([`Told`]), after every admission and
//! every list. That is one member's word, so for the newcomer even a proven change waits until
//! somebody with the right accepts it. Any member, a newcomer included, passes on what it knows.
//!
//! Somebody who agreed to the move and comes in later gets all of it with the admission itself
//! ([`Handed`]), before reading or sending anything, and with it the deletion times that the others
//! applied to their old copies. An agreed removal keeps such a person out, and an agreed limit is
//! made before the admission.
use super::{
    fresh, lost,
    past::{self, Change, Later, Settings, Taking},
    proof,
};
use crate::{
    AndonScope, AuthorityRules, Endpoint, OutboxId, Result, RoleMutation, RoleWrite, SdkError,
    endpoint::Ctx,
    space::{self, SpaceKind, SpaceRecord},
    space_management::PolicyChange,
};
use rtk_broker::succession::fresh::{Assembly as Archive, LaterChange, LaterChanges};
use rtk_proto::{AndonControl, ControlPayload, Payload, Signed};
use rtk_types::{
    DeviceId, DurationMs, Generation, MessageRef, Outcome, PrincipalId, RetentionClass, Seq,
    SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// What was brought to a space after its opening.
const LATE: &str = "succession-late-changes";
pub(crate) const CONTROL: &str = "rtk-sdk.succession-late/1";
/// Changes remembered for each person who brought some, also the ones that are settled. Nobody can
/// fill the list for the others.
const MOST: usize = 256;
/// Changes taken from one device that tells what waits.
const MOST_TOLD: usize = 16 * MOST;
/// How long the other devices leave a change to the one whose person brought or accepted it, and the
/// telling to the one that let somebody in or brought the list.
const TURN: DurationMs = DurationMs::from_mins(10);
/// What somebody who joined since still has to be told, by space.
const UNTOLD: &str = "succession-late-untold";
/// About how much one message tells.
const PAGE: usize = 32 * 1024;

#[derive(Serialize, Deserialize)]
enum Said {
    List(Signed<LaterChanges>),
    /// An administrator's decision on changes of a list.
    Decided {
        changes: BTreeSet<[u8; 32]>,
        accept: bool,
    },
    /// What waits, for whoever joined since.
    Told(Vec<Told>),
}

/// A change as somebody who cannot judge it is told of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Told {
    later: Later,
    /// Whose device [`Taking::Device`] means: a newcomer does not know the old space's places.
    device: Option<(PrincipalId, DeviceId)>,
    by: PrincipalId,
    proof: Option<Seq>,
}

/// A change as an agreed member gets it with the admission: as it stands for the others.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Handed {
    told: Told,
    message: MessageRef,
    state: State,
}

/// Which waiting changes nobody has told the newest members of yet.
#[derive(Serialize, Deserialize)]
struct Untold {
    /// Whose turn it is first, and since when.
    turn: (PrincipalId, DeviceId),
    since: Timestamp,
    /// What a sequenced message told since the last admission or list.
    told: BTreeSet<[u8; 32]>,
    /// The message of this device that is on its way.
    sending: Option<OutboxId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    /// It waits for a person.
    Open,
    /// It counts and is not made yet.
    Agreed,
    /// An administrator did not believe it. Only a proof brings it up again.
    Declined,
    /// Made or without an object. It never comes up again.
    Closed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    later: Later,
    /// Whose device [`Taking::Device`] means.
    device: Option<(PrincipalId, DeviceId)>,
    /// Whose device says so.
    by: PrincipalId,
    /// The message that brought it.
    message: MessageRef,
    /// Whose turn it is first to make it, and since when.
    turn: (PrincipalId, DeviceId),
    since: Timestamp,
    state: State,
    /// Where the message stands that proves it.
    proof: Option<Seq>,
    /// Who told this device of it, if it did not read the list itself.
    told: Option<PrincipalId>,
}

impl Entry {
    /// Whether `later` is the same change. Whoever brings a list names the position, so a proven
    /// change goes by its message: another position must not make it count once more.
    fn is(&self, later: &Later, proof: Option<Seq>) -> bool {
        self.later == *later
            || self.later.change == later.change
                && match (self.proof, proof) {
                    (Some(held), Some(new)) => held == new,
                    (None, Some(new)) => new <= self.later.position,
                    (Some(held), None) => held <= later.position,
                    (None, None) => false,
                }
    }

    /// Whether a proof still makes a difference.
    fn undecided(&self) -> bool {
        matches!(self.state, State::Open | State::Declined)
    }

    /// Whether somebody still has to decide on it or make it.
    fn waits(&self) -> bool {
        matches!(self.state, State::Open | State::Agreed)
    }

    fn told(&self) -> Told {
        Told {
            later: self.later.clone(),
            device: self.device,
            by: self.by,
            proof: self.proof,
        }
    }

    fn deadline(&self) -> bool {
        matches!(&self.later.change, Change::Taken(taking)
            if matches!(**taking, Taking::Deadline(_)))
    }

    /// Whom this takes out of the space: a person, or only one device of theirs.
    fn removes(&self) -> Option<(PrincipalId, Option<DeviceId>)> {
        let Change::Taken(taking) = &self.later.change else {
            return None;
        };
        match &**taking {
            Taking::Person(person) => Some((*person, None)),
            Taking::Limits(person, rules) if rules.revoked => Some((*person, None)),
            Taking::Device(_) => self.device.map(|(person, device)| (person, Some(device))),
            _ => None,
        }
    }

    /// The same for everybody who means the same change, whichever message told of it.
    fn digest(&self) -> Result<[u8; 32]> {
        digest(&self.later, self.device)
    }
}

/// A change that came late.
pub struct LateChange {
    pub change: LaterChange,
    /// Where its own signed message stands, if that shows it.
    pub proven: Option<Seq>,
}

/// A list of changes that waits for an administrator.
pub struct WaitingChanges {
    pub message: MessageRef,
    /// Whose word they are.
    pub by: PrincipalId,
    pub changes: Vec<String>,
    /// Who told this device of them, if it joined too late to read the list itself.
    pub told: Option<PrincipalId>,
    /// Whoever told of them says that their own signed messages prove them.
    pub proven: bool,
    /// Whether this device's person can decide.
    pub may_decide: bool,
}

/// One change that this device queued. A commit and a message reach the server differently.
pub enum LateStep {
    Commit(OutboxId),
    Message(OutboxId),
}

/// Where the later changes stand in the new space.
#[derive(Default)]
pub struct LateList {
    /// What this call queued. Nothing is left for this device to do where it is `None`.
    pub queued: Option<(String, LateStep)>,
    /// What takes something away and needs somebody else: with other rights, or because this device
    /// cannot remove itself.
    pub refused: Vec<String>,
    /// What this person may change and the space does not take as it stands, with the reason.
    pub failed: Vec<(String, Outcome)>,
}

/// The outcome if the space or its rules turned a change down. `None` where this device itself
/// failed, and says nothing about the change.
fn turned_down(error: &SdkError) -> Option<Outcome> {
    match error {
        SdkError::Store(_)
        | SdkError::Codec(_)
        | SdkError::Transport(_)
        | SdkError::Net(_)
        | SdkError::Pool(_)
        | SdkError::KeyStore(_)
        | SdkError::Failpoint(_) => None,
        decision => Some(rtk_types::HasOutcome::outcome(decision)),
    }
}

enum Act {
    Remove(PrincipalId, DeviceId),
    Role(RoleWrite),
    Rules(Generation, Box<PolicyChange>),
    Limits(PrincipalId, Box<AuthorityRules>),
    Stop(AndonScope, AndonControl),
    NoReports,
}

fn digest(later: &Later, device: Option<(PrincipalId, DeviceId)>) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.succession.late/1",
        &(later, device),
    )?)
}

/// Whose device `later` removes, by the roster at the agreed position.
fn device_of(archive: &Archive, later: &Later) -> Option<(PrincipalId, DeviceId)> {
    let Change::Taken(taking) = &later.change else {
        return None;
    };
    let Taking::Device(slot) = &**taking else {
        return None;
    };
    let lost = archive.certificate.offer.statement.lost.as_ref()?;
    let cert = &lost.roster.get(slot)?.statement;
    Some((cert.principal, cert.device))
}

fn entries(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<Entry>> {
    Ok(ctx.tx.get(LATE, space.as_bytes())?.unwrap_or_default())
}

fn archive(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Archive>> {
    ctx.tx.get(fresh::ARCHIVE, space.as_bytes())
}

/// In a space of two nobody administers, and both are asked.
fn decides(record: &SpaceRecord, person: PrincipalId, at: Timestamp) -> bool {
    matches!(record.policy.kind, SpaceKind::Direct { .. })
        || record.policy.holds_at(person, "space:admin", at)
}

/// The changes in `account` that the members of `space` did not know when they agreed.
fn unknown(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    account: Signed<LaterChanges>,
) -> Result<Vec<(Later, PrincipalId, LateChange)>> {
    let active = fresh::live(ctx.tx, space)?.ok_or(Outcome::NotFound)?;
    let (source, at) = {
        let statement = &active.plan.statement;
        (statement.space, statement.anchor.seq)
    };
    let saved = archive(ctx, space)?.ok_or(Outcome::NotFound)?;
    let offer = &saved.certificate.offer.statement;
    let agreed = fresh::agreed_later(offer, &saved.certificate.ballots, at)?
        .ok_or(Outcome::CapabilityAbsent)?;
    let devices = offer.lost.as_ref().ok_or(Outcome::Fenced)?.devices();
    let proofs = account.statement.proofs.clone();
    let by = devices
        .get(&account.statement.device)
        .ok_or(Outcome::PolicyDenied)?
        .0;
    let mut found = past::known(offer, &devices, &[account], at)?;
    found.retain(|(later, _)| !agreed.contains(later));
    let shown = past::shown(&found, &devices);
    let old = space::load(ctx.tx, source)?;
    // Whoever no longer knows the rules of that time cannot judge a proof.
    let before = past::sealed_at(ctx.tx, &old, at)
        .ok()
        .map(|rules| proof::Before {
            space: source,
            at,
            policy: rules.policy,
            devices,
            earlier: Default::default(),
        });
    let mut result = Vec::new();
    for ((later, _), change) in found.into_iter().zip(shown) {
        let proven = match &before {
            Some(before) => proof::holds(ctx, before, &later, &proofs)?,
            None => None,
        };
        result.push((later, by, LateChange { change, proven }));
    }
    Ok(result)
}

/// A list or a decision reached `record`'s space.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    message: MessageRef,
    from: (PrincipalId, DeviceId),
    at: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let space = record.space;
    let saved = archive(ctx, space)?;
    let mut held = entries(ctx, space)?;
    match rtk_codec::from_slice::<Said>(bytes)? {
        Said::List(account) => {
            // Whoever came after the move has nothing to compare it with, and is told.
            let Some(saved) = &saved else {
                return Ok(());
            };
            for (later, by, late) in unknown(ctx, space, account)? {
                if !late.change.applied {
                    continue;
                }
                let state = if late.proven.is_some() {
                    State::Agreed
                } else {
                    State::Open
                };
                let room = held.iter().filter(|entry| entry.by == by).count() < MOST;
                match held.iter_mut().find(|entry| entry.is(&later, late.proven)) {
                    Some(entry) if entry.undecided() && late.proven.is_some() => {
                        (entry.state, entry.turn, entry.since) = (state, from, ctx.now);
                        entry.proof = late.proven;
                    }
                    Some(_) => {}
                    None if room => held.push(Entry {
                        device: device_of(saved, &later),
                        told: None,
                        later,
                        by,
                        message,
                        turn: from,
                        since: ctx.now,
                        state,
                        proof: late.proven,
                    }),
                    None => return Err(Outcome::Overloaded.into()),
                }
            }
            let roster = space::roster(ctx, space)?;
            if roster.iter().any(|member| !agreed_with(saved, member)) {
                owe(ctx, space, from)?;
            }
        }
        Said::Told(list) => {
            let digests = list
                .iter()
                .map(|told| digest(&told.later, told.device))
                .collect::<Result<Vec<_>>>()?;
            if let Some(mut untold) = ctx.tx.get::<Untold>(UNTOLD, space.as_bytes())? {
                untold.told.extend(digests);
                ctx.tx.put(UNTOLD, space.as_bytes(), &untold)?;
            }
            hear(ctx, &mut held, message, from, list);
        }
        Said::Decided { changes, accept } => {
            if !decides(record, from.0, at) {
                return Err(Outcome::PolicyDenied.into());
            }
            for entry in held.iter_mut().filter(|entry| entry.state == State::Open) {
                if changes.contains(&entry.digest()?) {
                    entry.state = if accept {
                        State::Agreed
                    } else {
                        State::Declined
                    };
                    (entry.turn, entry.since) = (from, ctx.now);
                }
            }
        }
    }
    apply_agreed_deadlines(ctx, space, &mut held)?;
    ctx.tx.put(LATE, space.as_bytes(), &held)
}

/// A deletion time reaches every device's own copy of the old messages at once.
fn apply_agreed_deadlines(ctx: &mut Ctx<'_>, space: SpaceId, held: &mut [Entry]) -> Result<()> {
    let due: Vec<_> = held
        .iter_mut()
        .filter(|entry| entry.state == State::Agreed && entry.deadline())
        .map(|entry| {
            entry.state = State::Closed;
            entry.later.clone()
        })
        .collect();
    if !due.is_empty() {
        // Whoever joined since has no copy of the old messages.
        if let Some(active) = fresh::live(ctx.tx, space)? {
            let source = active.plan.statement.space;
            lost::apply_deadlines(ctx, source, &past::deadlines(&due))?;
        }
    }
    Ok(())
}

/// What `member` gets with the admission, if that person's agreement named this device. What
/// nobody decided yet is left to [`tell`] where there is too much of it.
pub(crate) fn handed(
    ctx: &Ctx<'_>,
    space: SpaceId,
    member: &rtk_proto::DeviceCertificate,
) -> Result<Vec<Handed>> {
    if !archive(ctx, space)?.is_some_and(|saved| agreed_with(&saved, member)) {
        return Ok(Vec::new());
    }
    let mut list = Vec::new();
    let mut size = 0;
    for entry in entries(ctx, space)? {
        let open = entry.state == State::Open;
        if !entry.waits() && !(entry.deadline() && entry.state == State::Closed) {
            continue;
        }
        let handed = Handed {
            told: entry.told(),
            message: entry.message,
            state: entry.state,
        };
        if open {
            size += rtk_codec::to_vec(&handed)?.len();
            if size > PAGE {
                continue;
            }
        }
        list.push(handed);
    }
    Ok(list)
}

/// This device agreed to the move and came in now, let in by `from`.
pub(crate) fn take_handed(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    from: (PrincipalId, DeviceId),
    list: Vec<Handed>,
) -> Result<()> {
    if list.is_empty() || archive(ctx, space)?.is_none() {
        return Ok(());
    }
    if list.len() > MOST_TOLD {
        return Err(Outcome::Overloaded.into());
    }
    let mut held = entries(ctx, space)?;
    for Handed {
        told,
        message,
        state,
    } in list
    {
        if !matches!(told.later.change, Change::Taken(_)) {
            continue;
        }
        let mut entry = Entry {
            later: told.later,
            device: told.device,
            by: told.by,
            message,
            turn: from,
            since: ctx.now,
            state,
            proof: told.proof,
            told: Some(from.0),
        };
        if entry.deadline() && entry.state == State::Closed {
            // The others applied it to their copies. It is still due here.
            entry.state = State::Agreed;
        }
        match held
            .iter_mut()
            .find(|known| known.is(&entry.later, entry.proof) && known.device == entry.device)
        {
            Some(known) if known.undecided() && entry.state == State::Agreed => *known = entry,
            Some(_) => {}
            None => held.push(entry),
        }
    }
    apply_agreed_deadlines(ctx, space, &mut held)?;
    ctx.tx.put(LATE, space.as_bytes(), &held)
}

fn agreed_with(saved: &Archive, member: &rtk_proto::DeviceCertificate) -> bool {
    saved.agreements.iter().any(|agreement| {
        let of = &agreement.statement;
        (of.principal, of.device) == (member.principal, member.device)
    })
}

/// Whether a change that counts takes this person or device out. Nobody lets either in by the
/// agreement from before it.
pub(super) fn barred(
    ctx: &Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    device: DeviceId,
) -> Result<bool> {
    Ok(entries(ctx, space)?
        .iter()
        .filter(|entry| entry.state == State::Agreed)
        .filter_map(Entry::removes)
        .any(|(out, only)| out == person && only.is_none_or(|only| only == device)))
}

pub(super) fn refuse_barred(
    ctx: &Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    device: DeviceId,
) -> Result<()> {
    if barred(ctx, space, person, device)? {
        return Err(SdkError::RecoveryStep {
            outcome: Outcome::NotAdmitted,
            reason: "This person or device was removed before the old server was lost. That became known after the agreement, so the agreement no longer lets them in. An administrator can invite them anew.",
        });
    }
    Ok(())
}

/// Before an agreed member comes in: nothing that counts takes the person out, and a limit on
/// them that counts is part of the rules.
pub(crate) fn require_admissible(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    member: &rtk_proto::DeviceCertificate,
) -> Result<()> {
    refuse_barred(ctx, space, member.principal, member.device)?;
    for entry in entries(ctx, space)? {
        let limits = matches!(&entry.later.change, Change::Taken(taking)
            if matches!(&**taking, Taking::Limits(person, _) if *person == member.principal));
        if limits && entry.state == State::Agreed && !missing(ctx, space, &entry)?.is_empty() {
            return Err(SdkError::RecoveryStep {
                outcome: Outcome::PolicyInputStale,
                reason: "A limit on this person from before the old server was lost is not part of the new rules yet. Take the missed changes first and repeat admit.",
            });
        }
    }
    Ok(())
}

/// Whether the agreement can still let in whom `entry` takes out.
fn awaits_removed(ctx: &Ctx<'_>, space: SpaceId, entry: &Entry) -> Result<bool> {
    let Some((person, device)) = entry.removes() else {
        return Ok(false);
    };
    Ok(fresh::awaits(ctx.tx, space, person)?
        && match device {
            Some(device) => fresh::agreed_device(ctx, space, person)? == device,
            None => true,
        })
}

/// Take over what `from` says is still waiting and this device has never heard of.
fn hear(
    ctx: &Ctx<'_>,
    held: &mut Vec<Entry>,
    message: MessageRef,
    from: (PrincipalId, DeviceId),
    list: Vec<Told>,
) {
    for told in list {
        // What gives something is no restriction, whoever says so.
        if !matches!(told.later.change, Change::Taken(_)) {
            continue;
        }
        let known =
            |entry: &&mut Entry| entry.is(&told.later, told.proof) && entry.device == told.device;
        match held.iter_mut().find(known) {
            // This device never judged the proof itself, so it asks once more.
            Some(entry)
                if entry.state == State::Declined
                    && entry.told.is_some()
                    && entry.proof.is_none()
                    && told.proof.is_some() =>
            {
                (entry.state, entry.proof, entry.since) = (State::Open, told.proof, ctx.now);
                (entry.message, entry.told) = (message, Some(from.0));
            }
            Some(_) => {}
            None => {
                let from_them = |entry: &&Entry| entry.told == Some(from.0);
                if held.iter().filter(from_them).count() >= MOST_TOLD {
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Control,
                        "more restrictions from before the move than one member can tell of",
                        space = message.space,
                        seq = message.seq,
                        limit = MOST_TOLD
                    );
                    return;
                }
                held.push(Entry {
                    later: told.later,
                    device: told.device,
                    by: told.by,
                    message,
                    turn: from,
                    since: ctx.now,
                    state: State::Open,
                    proof: told.proof,
                    told: Some(from.0),
                });
            }
        }
    }
}

/// Somebody here cannot know what waits. `first` tells it, and after a while anybody does.
fn owe(ctx: &Ctx<'_>, space: SpaceId, first: (PrincipalId, DeviceId)) -> Result<()> {
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Control,
        "members who joined after the move have to be told what waits",
        space
    );
    ctx.tx.put(
        UNTOLD,
        space.as_bytes(),
        &Untold {
            turn: first,
            since: ctx.now,
            told: BTreeSet::new(),
            sending: None,
        },
    )
}

/// `committer` let somebody in.
pub(crate) fn members_came(
    ctx: &Ctx<'_>,
    space: SpaceId,
    committer: (PrincipalId, DeviceId),
) -> Result<()> {
    if entries(ctx, space)?.iter().any(Entry::waits) {
        owe(ctx, space, committer)?;
    }
    Ok(())
}

/// The next message that tells the newest members of `space` what waits. `None` if nothing is left,
/// if it is another device's turn or if the last one is on its way.
fn tell(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<OutboxId>> {
    let Some(mut untold) = ctx.tx.get::<Untold>(UNTOLD, space.as_bytes())? else {
        return Ok(None);
    };
    if let Some(id) = untold.sending
        && crate::newcomer::is_open(ctx.tx, id)?
    {
        return Ok(None);
    }
    let mut list = Vec::new();
    let mut size = 0;
    for entry in entries(ctx, space)?.into_iter().filter(Entry::waits) {
        if untold.told.contains(&entry.digest()?) {
            continue;
        }
        let told = entry.told();
        size += rtk_codec::to_vec(&told)?.len();
        if size > PAGE && !list.is_empty() {
            break;
        }
        list.push(told);
    }
    if list.is_empty() {
        ctx.tx.delete(UNTOLD, space.as_bytes())?;
        return Ok(None);
    }
    let me = (ctx.principal()?, ctx.inner.device);
    if untold.turn != me && untold.since.saturating_add(TURN) > ctx.now {
        return Ok(None);
    }
    let id = queue(ctx, space, &Said::Told(list))?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Control,
        "telling members who joined after the move what waits",
        space
    );
    untold.sending = Some(id);
    ctx.tx.put(UNTOLD, space.as_bytes(), &untold)?;
    Ok(Some(id))
}

/// After every item of `space`: what it made, or what has no object there any more, is done.
pub(crate) fn settle(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let mut held = entries(ctx, space)?;
    if !held.iter().any(Entry::waits) || !space::load(ctx.tx, space)?.is_operational() {
        return Ok(());
    }
    let mut changed = false;
    for entry in &mut held {
        if entry.waits()
            && !entry.deadline()
            && missing(ctx, space, entry)?.is_empty()
            && !awaits_removed(ctx, space, entry)?
        {
            entry.state = State::Closed;
            changed = true;
        }
    }
    if changed {
        ctx.tx.put(LATE, space.as_bytes(), &held)?;
    }
    Ok(())
}

fn text(entry: &Entry) -> String {
    match &entry.later.change {
        Change::Taken(taking) => past::describe(taking, entry.device.map(|(person, _)| person)),
        Change::Dropped(_) => String::new(),
    }
}

/// What is still to be done in `space` for `entry`, compared with its rules as they are now.
fn missing(ctx: &mut Ctx<'_>, space: SpaceId, entry: &Entry) -> Result<Vec<Act>> {
    let Change::Taken(taking) = &entry.later.change else {
        return Ok(Vec::new());
    };
    let record = space::load(ctx.tx, space)?;
    let policy = &record.policy;
    let roster = space::shown_roster(ctx, space)?;
    let gone = |person: PrincipalId, device: Option<DeviceId>| -> Vec<Act> {
        roster
            .iter()
            .filter(|cert| {
                cert.principal == person && device.is_none_or(|device| cert.device == device)
            })
            .map(|cert| Act::Remove(person, cert.device))
            .collect::<Vec<_>>()
    };
    Ok(match &**taking {
        Taking::Person(person) => gone(*person, None),
        Taking::Limits(person, rules) if rules.revoked => gone(*person, None),
        Taking::Device(_) => match entry.device {
            Some((person, device)) => gone(person, Some(device)),
            None => Vec::new(),
        },
        Taking::Limits(person, rules) if policy.concerns(*person) => {
            let held = policy
                .rules(*person)
                .map(std::borrow::Cow::into_owned)
                .unwrap_or_default();
            let both = past::stricter(&held, rules, &space::expected_rights(policy, *person));
            if past::same_limits(&both, &held) {
                Vec::new()
            } else {
                vec![Act::Limits(*person, Box::new(both))]
            }
        }
        Taking::Limits(..) | Taking::Deadline(_) => Vec::new(),
        Taking::Role(after) => match policy.roles.get(&after.role) {
            Some(held) => {
                let both = past::narrower(&held.statement, after);
                if past::same_role(&both, &held.statement) {
                    Vec::new()
                } else {
                    vec![Act::Role(write(both))]
                }
            }
            None => Vec::new(),
        },
        Taking::NoRole(name) => match policy.roles.get(name) {
            Some(held) if !held.statement.holders.is_empty() => {
                let mut role = held.statement.clone();
                role.holders.clear();
                vec![Act::Role(write(role))]
            }
            _ => Vec::new(),
        },
        Taking::Settings(after) => {
            let held = Settings::of(policy, &record.group);
            let both = held.with_late(after, policy, &record.group);
            if both == held {
                Vec::new()
            } else {
                let (mut next, mut group) = (policy.clone(), record.group.clone());
                both.set(&mut next, &mut group);
                let change = PolicyChange {
                    policy: (next.policy != policy.policy).then(|| next.policy.clone()),
                    retention: (next.retention_ceiling != policy.retention_ceiling)
                        .then(|| RetentionClass::new(next.retention_floor, next.retention_ceiling))
                        .flatten(),
                    group: (group != record.group).then_some(group),
                    witness_k: (next.witness_k != policy.witness_k).then_some(next.witness_k),
                    kt_max_staleness: (next.kt_max_staleness != policy.kt_max_staleness)
                        .then_some(next.kt_max_staleness),
                    approval_threshold: (next.approval_threshold != policy.approval_threshold)
                        .then_some(next.approval_threshold),
                    linked_ceiling: (next.linked_ceiling != policy.linked_ceiling)
                        .then_some(next.linked_ceiling),
                    ..Default::default()
                };
                vec![Act::Rules(policy.generation, Box::new(change))]
            }
        }
        Taking::Reporting => {
            let off = |p: &crate::ReportingPolicy| p.recipient.is_none();
            if policy.reporting.as_ref().is_some_and(off) {
                Vec::new()
            } else {
                vec![Act::NoReports]
            }
        }
        Taking::Stop(scope, raised) => {
            let held = crate::andon::held(ctx.tx, space)?
                .get(scope)
                .copied()
                .unwrap_or_default();
            let mut acts = Vec::new();
            if raised.pause_dispatch && !held.pause_dispatch {
                acts.push(Act::Stop(*scope, AndonControl::PauseDispatch));
            }
            if raised.stop_execution && !held.stop_execution {
                acts.push(Act::Stop(*scope, AndonControl::StopExecution));
            }
            acts
        }
    })
}

fn write(role: crate::RoleEdit) -> RoleWrite {
    RoleWrite {
        role: role.role,
        expected: role.version,
        rights: role.rights,
        constraints: role.constraints,
        holders: role.holders,
        parents: role.parents,
        expires: role.expires,
        reason: "A restriction from the former server's time that became known late".into(),
        stop: BTreeSet::new(),
    }
}

impl Endpoint {
    /// Read what somebody who was away knows of changes after the agreed position, and hand it to
    /// the members of the new space. Nothing is sent if they have every change of it already.
    pub async fn bring_late(
        &self,
        space: SpaceId,
        account: Signed<LaterChanges>,
    ) -> Result<(Vec<LateChange>, Option<OutboxId>)> {
        self.run_changed(move |ctx| {
            let found = unknown(ctx, space, account.clone())?;
            let held = entries(ctx, space)?;
            let new = found.iter().any(|(later, _, late)| {
                late.change.applied
                    && held
                        .iter()
                        .find(|entry| entry.is(later, late.proven))
                        .is_none_or(|entry| late.proven.is_some() && entry.undecided())
            });
            let queued = if new {
                Some(queue(ctx, space, &Said::List(account))?)
            } else {
                None
            };
            Ok((found.into_iter().map(|(_, _, late)| late).collect(), queued))
        })
        .await
    }

    /// The lists in `space` that wait for an administrator.
    pub async fn waiting_changes(&self, space: SpaceId) -> Result<Vec<WaitingChanges>> {
        self.run(move |ctx| {
            let mut lists: Vec<WaitingChanges> = Vec::new();
            for entry in entries(ctx, space)? {
                if entry.state != State::Open {
                    continue;
                }
                let text = text(&entry);
                let proven = entry.proof.is_some();
                let same = |list: &&mut WaitingChanges| {
                    (list.message, list.by, list.proven) == (entry.message, entry.by, proven)
                };
                match lists.iter_mut().find(same) {
                    Some(list) => list.changes.push(text),
                    None => {
                        let record = space::load(ctx.tx, space)?;
                        lists.push(WaitingChanges {
                            message: entry.message,
                            by: entry.by,
                            changes: vec![text],
                            told: entry.told,
                            proven,
                            may_decide: decides(&record, ctx.principal()?, ctx.now),
                        });
                    }
                }
            }
            Ok(lists)
        })
        .await
    }

    /// Accept or decline what is open of the list at `position`. Every member follows it.
    pub async fn decide_late(
        &self,
        space: SpaceId,
        position: Seq,
        accept: bool,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if !decides(&record, ctx.principal()?, ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            let changes = entries(ctx, space)?
                .iter()
                .filter(|entry| entry.state == State::Open && entry.message.seq == position)
                .map(Entry::digest)
                .collect::<Result<BTreeSet<_>>>()?;
            if changes.is_empty() {
                return Err(Outcome::NotFound.into());
            }
            queue(ctx, space, &Said::Decided { changes, accept })
        })
        .await
    }

    /// Queue what this device should tell members who joined after a move. The spaces it does so in.
    pub async fn tell_late(&self) -> Result<Vec<SpaceId>> {
        let owes = |ctx: &mut Ctx<'_>| Ok(!ctx.tx.scan::<Untold>(UNTOLD, &[])?.is_empty());
        if !self.run(owes).await? {
            return Ok(Vec::new());
        }
        self.run_changed(|ctx| {
            let mut told = Vec::new();
            for (key, _) in ctx.tx.scan::<Untold>(UNTOLD, &[])? {
                let space = SpaceId::from_bytes(crate::store::exact(&key, "late changes")?);
                if space::load(ctx.tx, space)?.is_operational() && tell(ctx, space)?.is_some() {
                    told.push(space);
                }
            }
            Ok(told)
        })
        .await
    }

    /// The spaces where this device should make a change now.
    pub async fn late_due(&self) -> Result<Vec<SpaceId>> {
        self.run(|ctx| {
            let me = (ctx.principal()?, ctx.inner.device);
            // Nobody can remove the device that they commit with.
            let own = |act: &Act| matches!(act, Act::Remove(p, d) if (*p, *d) == me);
            let mut due = Vec::new();
            for (key, held) in ctx.tx.scan::<Vec<Entry>>(LATE, &[])? {
                let space = SpaceId::from_bytes(crate::store::exact(&key, "late changes")?);
                for entry in &held {
                    if entry.state == State::Agreed
                        && (entry.turn == me || entry.since.saturating_add(TURN) <= ctx.now)
                        && !missing(ctx, space, entry)?.iter().all(own)
                    {
                        due.push(space);
                        break;
                    }
                }
            }
            Ok(due)
        })
        .await
    }

    /// Queue the next restriction that counts in the new space, is not made yet and that this
    /// device may make. Ask again once it is applied here.
    pub async fn take_late(&self, space: SpaceId) -> Result<LateList> {
        let mut list = LateList::default();
        let (me, may_decide, acts) = self
            .run(move |ctx| {
                let me = (ctx.principal()?, ctx.inner.device);
                let may_decide = decides(&space::load(ctx.tx, space)?, me.0, ctx.now);
                let mut acts = Vec::new();
                for entry in entries(ctx, space)? {
                    if entry.state == State::Agreed {
                        let text = text(&entry);
                        let found = missing(ctx, space, &entry)?;
                        for act in found {
                            // If the rest cannot be made, how long messages stay still can.
                            let retention = match &act {
                                Act::Rules(base, change)
                                    if change.policy.is_some()
                                        || change.group.is_some()
                                        || change.witness_k.is_some()
                                        || change.kt_max_staleness.is_some()
                                        || change.approval_threshold.is_some()
                                        || change.linked_ceiling.is_some() =>
                                {
                                    change.retention.map(|retention| (*base, retention))
                                }
                                _ => None,
                            };
                            acts.push((text.clone(), act));
                            if let Some((base, retention)) = retention {
                                let change = PolicyChange {
                                    retention: Some(retention),
                                    ..Default::default()
                                };
                                let text = "a shorter time that messages stay".into();
                                acts.push((text, Act::Rules(base, Box::new(change))));
                            }
                        }
                    }
                }
                Ok((me, may_decide, acts))
            })
            .await?;
        for (text, act) in acts {
            let done: Result<LateStep> = match act {
                Act::Remove(person, device) if (person, device) == me => {
                    list.refused.push(text);
                    continue;
                }
                Act::Remove(person, device) => self
                    .run_changed(move |ctx| {
                        crate::space_management::queue_removal(ctx, space, person, device)
                    })
                    .await
                    .map(LateStep::Commit),
                Act::Role(write) => self
                    .write_role(space, write, RoleMutation::Edit)
                    .await
                    .map(LateStep::Message),
                Act::Rules(base, change) => self
                    .change_space_policy(space, base, *change)
                    .await
                    .map(|(id, _)| LateStep::Commit(id)),
                Act::Limits(person, rules) => self
                    .run_changed(move |ctx| {
                        crate::authority::queue_authority(ctx, space, person, *rules)
                    })
                    .await
                    .map(LateStep::Message),
                Act::NoReports => self
                    .run_changed(move |ctx| {
                        let recipient = None;
                        crate::reporting::declare(ctx, crate::ReportingPolicy { space, recipient })
                    })
                    .await
                    .map(LateStep::Message),
                Act::Stop(scope, control) => self
                    .andon(space, scope, control, true)
                    .await
                    .map(LateStep::Message),
            };
            match done {
                Ok(step) => {
                    list.queued = Some((text, step));
                    return Ok(list);
                }
                Err(error) => match turned_down(&error) {
                    Some(Outcome::PolicyDenied | Outcome::NotAdmitted) if !may_decide => {
                        list.refused.push(text);
                    }
                    Some(outcome) => list.failed.push((text, outcome)),
                    None => return Err(error),
                },
            }
        }
        Ok(list)
    }
}

fn queue(ctx: &mut Ctx<'_>, space: SpaceId, said: &Said) -> Result<OutboxId> {
    let thread = space::load(ctx.tx, space)?.main_thread;
    let body = rtk_codec::to_vec(said)?;
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body,
            }),
        ),
    )
}

#[cfg(feature = "test-support")]
impl Endpoint {
    /// Test support: hold the removal of `person` as a change that `by` brought after a move and
    /// that waits, as a member who was there at the move does.
    pub async fn hold_late_removal(
        &self,
        space: SpaceId,
        person: PrincipalId,
        by: PrincipalId,
    ) -> Result<()> {
        self.run(move |ctx| {
            let mut held = entries(ctx, space)?;
            let record = space::load(ctx.tx, space)?;
            held.push(Entry {
                later: Later {
                    position: Seq(1),
                    change: Change::Taken(Box::new(Taking::Person(person))),
                },
                device: None,
                by,
                message: MessageRef {
                    space,
                    seq: record.cursor,
                    header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
                },
                turn: (ctx.principal()?, ctx.inner.device),
                since: ctx.now,
                state: State::Open,
                proof: None,
                told: None,
            });
            ctx.tx.put(LATE, space.as_bytes(), &held)
        })
        .await
    }
}
