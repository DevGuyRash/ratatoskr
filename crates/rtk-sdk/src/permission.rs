//! Who may still get into a space (PRD §4.3, §12.3, §13.2, §13.5, §13.8, §13.9).
//!
//! One yes to one person is one record at the device that gave it, found by the digest of the
//! exact invitation that device signed. Whatever ends the yes deletes the record, in the
//! transaction in which this device learns of it. Only a new yes, of a person or of the space's
//! rule, writes one. Without a record nobody gets in: what the other side kept, sent late or put
//! together from several exchanges opens nothing, and an ending that is undone later stays one.
//!
//! The one way in beside it is the return of a restored member device (§4.6 step 4), which rests on
//! that device's own signed request and on its place in the roster. The invitation it takes is no
//! yes to anybody else, so it has no record.

use rtk_proto::{DeviceCertificate, KeyPackageRef, Signed};
use rtk_types::{DeviceId, LinkId, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::endpoint::Ctx;
use crate::outbox::OutboxId;
use crate::receive::verdict;
use crate::space::{self, CommitPurpose, Invitation, InvitationDigest, SpaceRecord};
use crate::{Result, Withdrawn};

/// By space, person and invitation.
const PERMISSION: &str = "admission-permission";

/// The one exchange a yes was given in, and the device it was given to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Exchange {
    pub request: RequestId,
    pub device: DeviceId,
    /// The KeyPackage a join request named, which is the one that was approved.
    pub key_package: Option<KeyPackageRef>,
    /// The link it redeems, unless it is about a join request.
    pub link: Option<LinkId>,
    pub until: Timestamp,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Permission {
    until: Timestamp,
    /// `None` for an invitation to the person, whichever of its devices answers.
    exchange: Option<Exchange>,
    /// The space's admission agent gave it, so it rests on the rule (§13.2).
    by_rule: bool,
    /// [`Ordered::Commit`].
    ordered: Option<OutboxId>,
    /// [`Ordered::Leave`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    leaving: bool,
}
/// The one removal of a person that does not end a yes to them: the yes ordered it itself, to take
/// out a device of theirs that never joined, or it was under way before the yes was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ordered {
    /// This commit of this device, and no other.
    Commit(OutboxId),
    /// They had asked to leave. Every member may carry that out, so it is the same removal whoever
    /// comes first.
    Leave,
}

fn of_person(space: SpaceId, person: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), person.as_bytes()].concat()
}
fn key(space: SpaceId, person: PrincipalId, invitation: &InvitationDigest) -> Vec<u8> {
    [of_person(space, person).as_slice(), invitation].concat()
}
/// The person and the invitation a key names.
fn named(key: &[u8]) -> Result<(PrincipalId, InvitationDigest)> {
    let bytes: [u8; 64] = crate::store::exact(key, "permission key")?;
    let (person, invitation) = bytes[16..].split_at(16);
    Ok((
        PrincipalId::from_bytes(crate::store::exact(person, "permission key")?),
        crate::store::exact(invitation, "permission key")?,
    ))
}

/// Write down the yes that `invitation` is. The caller judged it: [`stands`] where the space
/// exists, and its plan where it does not yet.
pub(crate) fn give(
    ctx: &Ctx<'_>,
    invitation: &Signed<Invitation>,
    exchange: Option<Exchange>,
    by_rule: bool,
    ordered: Option<Ordered>,
) -> Result<()> {
    let statement = &invitation.statement;
    let (space, person) = (statement.space, statement.invitee);
    for (key, held) in ctx
        .tx
        .scan::<Permission>(PERMISSION, &of_person(space, person))?
    {
        if held.until <= ctx.now {
            ctx.tx.delete(PERMISSION, &key)?;
        }
    }
    let permission = Permission {
        until: exchange.map_or(statement.expires, |of| of.until.min(statement.expires)),
        exchange,
        by_rule,
        ordered: None,
        leaving: false,
    };
    let key = key(space, person, &space::invitation_digest(invitation)?);
    ctx.tx.put(PERMISSION, &key, &permission.after(ordered))
}

/// `commit` is the step the yes that is `invitation` takes before anybody can answer it. Every other
/// removal of this person ends that yes, one by this device as well.
pub(crate) fn order(
    ctx: &Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    invitation: &InvitationDigest,
    commit: OutboxId,
) -> Result<()> {
    let key = key(space, person, invitation);
    let Some(held) = ctx.tx.get::<Permission>(PERMISSION, &key)? else {
        return Ok(());
    };
    let ordered = Some(Ordered::Commit(commit));
    ctx.tx.put(PERMISSION, &key, &held.after(ordered))
}

/// A definitive refusal ends the wait for this removal alone. The person
/// stayed in the space, so the invitation may still reach their other devices.
pub(crate) fn removal_refused(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    commit: OutboxId,
) -> Result<()> {
    for (key, held) in tx.scan::<Permission>(PERMISSION, space.as_bytes())? {
        if held.ordered == Some(commit) {
            tx.put(PERMISSION, &key, &held.after(None))?;
        }
    }
    Ok(())
}

/// Whether this device could give the yes now, by what the space is and by what it knows: asked
/// when it is given, when somebody answers it, and after each change of the space.
pub(crate) fn stands(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    person: PrincipalId,
    exchange: Option<&Exchange>,
    by_rule: bool,
) -> Result<()> {
    let me = ctx.principal()?;
    let asked = exchange.filter(|of| of.link.is_none());
    if exchange.is_some()
        || !crate::succession::agreed_add(ctx.tx, record.space, ctx.inner.device, person, None)?
    {
        record
            .policy
            .invitation_right(me, asked.is_some(), ctx.now)?;
    }
    // Whoever the evidence named stays out of the space its members went on in (§7.7).
    let excluded = record
        .policy
        .recovery
        .as_ref()
        .is_some_and(|r| r.excluded.contains(&person));
    if excluded || !space::admission_lock(&record.group).permits(person) {
        return Err(Outcome::PolicyDenied.into());
    }
    if let Some(link) = exchange.and_then(|of| of.link)
        && (!record
            .policy
            .live_join_links(ctx.now)
            .any(|open| open.link == link)
            || crate::links::has_ended(ctx, link)?)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    if let Some(asked) = asked {
        crate::auto_admit::judge_request(ctx, record, person, asked, by_rule)?;
    }
    Ok(())
}

/// The device behind `offer` may come in: this device said yes to it, nothing ended that since, and
/// it could be said now. Returns when the yes runs out by itself. While a change of the space by
/// this device is on its way, nobody is judged by what it replaces: `cas-conflict`, to be asked
/// again.
pub(crate) fn take(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    offer: &crate::JoinOffer,
) -> Result<Timestamp> {
    if crate::outbox::change_unapplied(ctx.tx, record)? {
        return Err(Outcome::CasConflict.into());
    }
    let (space, candidate) = (record.space, &offer.certificate.statement);
    let invitation = space::invitation_digest(&offer.invitation)?;
    let held: Permission = ctx
        .tx
        .get(PERMISSION, &key(space, candidate.principal, &invitation))?
        .filter(|held: &Permission| ctx.now < held.until)
        .ok_or(Outcome::NotAdmitted)?;
    let answers = held.exchange.is_none_or(|of| {
        of.device == candidate.device
            && of
                .key_package
                .is_none_or(|named| named == offer.consent.statement.key_package_ref)
    });
    let inside = space::roster(ctx, space)?
        .iter()
        .any(|member| (member.principal, member.device) == (candidate.principal, candidate.device));
    if !answers || inside {
        return Err(Outcome::NotAdmitted.into());
    }
    let person = candidate.principal;
    match verdict(stands(
        ctx,
        record,
        person,
        held.exchange.as_ref(),
        held.by_rule,
    ))? {
        Ok(()) => Ok(held.until),
        // It says nothing about the yes: something this device needs to know is not here yet.
        Err(Outcome::PolicyInputStale) => Err(Outcome::PolicyInputStale.into()),
        Err(_) => Err(Outcome::NotAdmitted.into()),
    }
}

/// Whether the yes that is `invitation` still lets `person` in.
pub(crate) fn is_open(
    ctx: &Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    invitation: &InvitationDigest,
) -> Result<bool> {
    Ok(open_until(ctx, space, person, invitation)?.is_some())
}
/// Until when it does, and which removal does not end it.
pub(crate) fn open_until(
    ctx: &Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    invitation: &InvitationDigest,
) -> Result<Option<(Timestamp, Option<Ordered>)>> {
    Ok(open(ctx, &key(space, person, invitation))?.map(|held| (held.until, held.ordered())))
}

fn open(ctx: &Ctx<'_>, key: &[u8]) -> Result<Option<Permission>> {
    let held: Option<Permission> = ctx.tx.get(PERMISSION, key)?;
    Ok(held.filter(|held| ctx.now < held.until))
}

/// Whether that yes is for after a removal of `person` that is still to come.
pub(crate) fn waits_for_removal(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    invitation: &InvitationDigest,
) -> Result<bool> {
    let key = key(space, person, invitation);
    let Some(held) = open(ctx, &key)? else {
        return Ok(false);
    };
    let waiting = match held.ordered() {
        None => return Ok(false),
        Some(Ordered::Leave) => {
            !crate::space_management::leaving_devices(ctx.tx, space, person)?.is_empty()
        }
        Some(Ordered::Commit(id)) => match crate::outbox::load(ctx.tx, id)? {
            // Older installations kept the condition after a definitive refusal.
            Some(entry) if matches!(entry.state, crate::outbox::EntryState::Failed(_)) => false,
            Some(entry) if entry.waits() => true,
            // Losing the outbox record is not proof of departure. A successful
            // removal normally clears the condition with the roster change.
            _ => {
                let roster = space::roster(ctx, space)?;
                // An unreadable snapshot has no members, even this device.
                roster.is_empty() || roster.iter().any(|member| member.principal == person)
            }
        },
    };
    if !waiting {
        // Remember the departure before an Add can put the person back on the roster.
        ctx.tx.put(PERMISSION, &key, &held.after(None))?;
    }
    Ok(waiting)
}
/// Whether the yes given in the exchange `request` still lets anybody in.
pub(crate) fn exchange_open(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<bool> {
    let held = ctx.tx.scan::<Permission>(PERMISSION, space.as_bytes())?;
    Ok(held
        .iter()
        .any(|(_, held)| held.is_of(request) && ctx.now < held.until))
}
/// Which yes ends.
pub(crate) enum Which<'a> {
    /// Cleanup by the exchange itself, which owns the decision about its guest.
    Exchange(RequestId),
    /// The one that is this invitation.
    Invitation(PrincipalId, &'a InvitationDigest),
    /// Every one to this person.
    Person(PrincipalId),
}
impl Permission {
    fn ordered(&self) -> Option<Ordered> {
        let commit = self.ordered.map(Ordered::Commit);
        commit.or(self.leaving.then_some(Ordered::Leave))
    }
    fn after(self, removal: Option<Ordered>) -> Self {
        let (ordered, leaving) = match removal {
            Some(Ordered::Commit(commit)) => (Some(commit), false),
            Some(Ordered::Leave) => (None, true),
            None => (None, false),
        };
        Self {
            ordered,
            leaving,
            ..self
        }
    }
    fn is_of(&self, request: RequestId) -> bool {
        self.exchange.is_some_and(|of| of.request == request)
    }
}

/// End what this device permitted. `cas-conflict` while it admits somebody by exactly that: once
/// they are in, only removing them helps. Returns whether an ordinary invitation or request was open.
pub(crate) fn end(ctx: &Ctx<'_>, space: SpaceId, which: Which<'_>) -> Result<bool> {
    let prefix = match which {
        Which::Exchange(_) => space.as_bytes().to_vec(),
        Which::Invitation(person, invitation) => key(space, person, invitation),
        Which::Person(person) => of_person(space, person),
    };
    let ended: Vec<_> = ctx
        .tx
        .scan::<Permission>(PERMISSION, &prefix)?
        .into_iter()
        .filter(|(_, held)| match which {
            Which::Exchange(request) => held.is_of(request),
            Which::Invitation(..) | Which::Person(_) => true,
        })
        .collect();
    if ended.is_empty() {
        return Ok(false);
    }
    // The link decision counts its invitation separately. Its permission can
    // outlive the Add until the Welcome has been handed off.
    let open = ended
        .iter()
        .any(|(_, held)| ctx.now < held.until && held.exchange.is_none_or(|of| of.link.is_none()));
    let under_way = under_way(ctx, space)?;
    for (key, held) in ended {
        if under_way == Some(named(&key)?.1) {
            return Err(Outcome::CasConflict.into());
        }
        match which {
            Which::Exchange(_) => ctx.tx.delete(PERMISSION, &key)?,
            _ => withdraw(ctx, &key, held)?,
        }
    }
    Ok(open)
}

/// A person or a rule took this yes back. Record the no before another collection or the
/// reservation deadline can turn it into a lapse.
fn withdraw(ctx: &Ctx<'_>, key: &[u8], held: Permission) -> Result<()> {
    if ctx.now < held.until
        && let Some(Exchange {
            link: Some(link),
            request,
            ..
        }) = held.exchange
    {
        crate::link_join::end_yes(ctx, link, request, true)?;
    }
    ctx.tx.delete(PERMISSION, key)
}

fn withdraw_all(ctx: &Ctx<'_>, prefix: &[u8]) -> Result<()> {
    for (key, held) in ctx.tx.scan::<Permission>(PERMISSION, prefix)? {
        withdraw(ctx, &key, held)?;
    }
    Ok(())
}

/// The invitation by which this device is letting somebody in right now.
fn under_way(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<InvitationDigest>> {
    let Some(commit) = space::find(ctx.tx, space)?.and_then(|record| record.pending_commit) else {
        return Ok(None);
    };
    match crate::outbox::load(ctx.tx, commit)?.map(|entry| entry.kind) {
        Some(crate::outbox::EntryKind::Commit(purpose)) => match *purpose {
            CommitPurpose::Add { invitation, .. } => {
                space::invitation_digest(&invitation).map(Some)
            }
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

/// End every invitation and request when this device rejoins after an absence.
pub(crate) fn ended_for(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    withdraw_all(ctx, space.as_bytes())?;
    crate::join_flow::end_requests(ctx, space, None)
}

/// The sequenced control that ends what other devices permitted a person. The broker orders every Add
/// after it, so one that was made without it is refused.
pub(crate) use rtk_proto::custody::ADMISSIONS_ENDED_CONTROL as ENDED_CONTROL;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionsEnded {
    person: PrincipalId,
}

/// Return whether this device ended an invitation or approval, even for a guest.
/// An empty local search is conclusive only if the caller found nothing and no other device can act.
fn end_person(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    allow_empty_guest: bool,
) -> Result<bool> {
    let invited = crate::link_join::withdraw_invitations(ctx, space, person)?;
    let open = end(ctx, space, Which::Person(person))?;
    if !allow_empty_guest
        && !invited
        && !open
        && space::find(ctx.tx, space)?.is_some_and(|record| record.policy.is_guest(person))
    {
        return Err(Outcome::CasConflict.into());
    }
    Ok(invited || open)
}

/// End every way into `space` that is open to `person`, whichever device opened it. A holder of
/// `space:admin` ends everybody's, anybody else what this person's other devices permitted.
/// `not-found` when nothing ended here and no other device would heed it.
pub(crate) fn end_elsewhere(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    known_open: bool,
) -> Result<Withdrawn> {
    let (me, record) = (ctx.principal()?, space::load(ctx.tx, space)?);
    let everybodys = record.policy.holds_at(me, "space:admin", ctx.now);
    let heeded = space::roster(ctx, space)?
        .iter()
        .any(|member| member.device != ctx.inner.device && (everybodys || member.principal == me));
    let ended = end_person(ctx, space, person, known_open || heeded)?;
    if !heeded {
        return if known_open || ended {
            Ok(Withdrawn::Here)
        } else {
            Err(Outcome::NotFound.into())
        };
    }
    // What they asked and nobody decided is no permission: it stays for whoever may decide it.
    let payload = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: ENDED_CONTROL.into(),
        body: rtk_codec::to_vec(&AdmissionsEnded { person })?,
    });
    crate::outbox::queue(ctx, crate::Compose::new(space, record.main_thread, payload))?;
    Ok(Withdrawn::OnItsWay)
}
/// Another member ended what lets a person in. It changes nothing members agree on: whether it is
/// heeded is each device's own matter.
pub(crate) fn apply_ended(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &crate::state_control::Author,
    bytes: &[u8],
) -> Result<()> {
    let AdmissionsEnded { person } = rtk_codec::from_slice(bytes)?;
    // This device ended its own when it sent this, and may have said yes to them again since.
    if author.device == ctx.inner.device {
        return Ok(());
    }
    let policy = space::load(ctx.tx, space)?.policy;
    if author.principal == ctx.principal()?
        || policy.holds_at(author.principal, "space:admin", ctx.now)
    {
        crate::contact::note_ended(ctx, space, person, author.principal)?;
        withdraw_all(ctx, &of_person(space, person))?;
        crate::link_join::withdraw_earlier(ctx, space, person, ctx.now)?;
    }
    Ok(())
}

/// This device's disk is older than what it did since, so nothing it permitted counts any more.
pub(crate) fn forget(tx: &crate::store::Tx<'_>) -> Result<()> {
    tx.delete_prefix(PERMISSION, &[])
}

/// [`forget`] for one space.
pub(crate) fn forget_in(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete_prefix(PERMISSION, space.as_bytes())
}

/// A commit was applied that took out the leaves in `removes`; `own` names it if this device made
/// it. Nobody whose device was taken out comes back by a yes from before, unless it is the removal that
/// yes was given for ([`Ordered`]), and a yes the new state no longer allows ends.
pub(crate) fn follow_roster(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    own: Option<OutboxId>,
    roster: &[DeviceCertificate],
    removes: &[DeviceCertificate],
    at: Timestamp,
) -> Result<()> {
    let gone: BTreeSet<_> = removes
        .iter()
        .filter(|removed| {
            roster.iter().all(|member| {
                (member.principal, member.device) != (removed.principal, removed.device)
            })
        })
        .map(|removed| removed.principal)
        .collect();
    for person in gone {
        // The requests to leave are still those from before this commit.
        let mut leaving = crate::space_management::leaving_devices(ctx.tx, space, person)?;
        let left = removes
            .iter()
            .filter(|removed| removed.principal == person)
            .all(|removed| leaving.remove(&removed.device));
        let remaining = left
            && roster
                .iter()
                .any(|member| member.principal == person && leaving.contains(&member.device));
        let held = ctx
            .tx
            .scan::<Permission>(PERMISSION, &of_person(space, person))?;
        crate::join_flow::end_requests(ctx, space, Some(person))?;
        // As with admissions-ended, the invitation may already have lapsed here.
        crate::link_join::withdraw_earlier(ctx, space, person, at)?;
        for (key, held) in held {
            let ordered = match held.ordered() {
                Some(Ordered::Commit(commit)) if own == Some(commit) => None,
                Some(Ordered::Leave) if left => remaining.then_some(Ordered::Leave),
                _ => {
                    ctx.tx.delete(PERMISSION, &key)?;
                    continue;
                }
            };
            ctx.tx.put(PERMISSION, &key, &held.after(ordered))?;
        }
        crate::contact::left_before_return(ctx, space, person, roster)?;
    }
    follow(ctx, space)
}

/// The state of `space` changed: every yes that could not be given any more ends, so that undoing
/// the change later revives none.
pub(crate) fn follow(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let held = ctx.tx.scan::<Permission>(PERMISSION, space.as_bytes())?;
    if held.is_empty() {
        return Ok(());
    }
    let record = space::load(ctx.tx, space)?;
    for (key, held) in held {
        let person = named(&key)?.0;
        let judged = stands(ctx, &record, person, held.exchange.as_ref(), held.by_rule);
        match verdict(judged)? {
            // What this device does not know yet is asked again when somebody answers.
            Ok(()) | Err(Outcome::PolicyInputStale) => {}
            Err(_) => withdraw(ctx, &key, held)?,
        }
    }
    Ok(())
}

impl crate::Endpoint {
    /// Whether `invitation` is one of this device's that still lets its invitee in.
    pub async fn invitation_is_open(&self, invitation: &Signed<Invitation>) -> Result<bool> {
        let digest = space::invitation_digest(invitation)?;
        let (space, invitee) = (invitation.statement.space, invitation.statement.invitee);
        self.run(move |ctx| is_open(ctx, space, invitee, &digest))
            .await
    }
    /// End the one `invitation` of this device. `cas-conflict` while somebody is being admitted
    /// by it or once its guest is in.
    pub async fn end_invitation(&self, invitation: &Signed<Invitation>) -> Result<()> {
        let digest = space::invitation_digest(invitation)?;
        let (space, invitee) = (invitation.statement.space, invitation.statement.invitee);
        let link = invitation.statement.link;
        self.run_changed(move |ctx| {
            if let Some(link) = link
                && space::find(ctx.tx, space)?.is_some_and(|record| {
                    record
                        .policy
                        .guest(invitee)
                        .is_some_and(|guest| guest.link == link)
                })
            {
                return Err(Outcome::CasConflict.into());
            }
            end(ctx, space, Which::Invitation(invitee, &digest)).map(drop)
        })
        .await
    }
    /// End every invitation of this device that lets `person` into `space`, and every approval of
    /// what they asked. `cas-conflict` during an Add or for a guest with nothing open.
    pub async fn end_invitations(&self, space: SpaceId, person: PrincipalId) -> Result<()> {
        self.run_changed(move |ctx| end_person(ctx, space, person, false).map(drop))
            .await
    }
}

#[test]
fn stored_permission_from_main_survives_a_round_trip() {
    #[derive(Serialize)]
    struct Legacy {
        until: Timestamp,
        exchange: Option<Exchange>,
        by_rule: bool,
        ordered: Option<OutboxId>,
    }

    for ordered in [None, Some(OutboxId([7; 16]))] {
        let old = Legacy {
            until: Timestamp::from_millis(1234),
            exchange: None,
            by_rule: false,
            ordered,
        };
        let bytes = rtk_codec::to_vec(&old).unwrap();
        let held: Permission = crate::store::stored(PERMISSION, &bytes).unwrap();
        assert_eq!(held.ordered(), ordered.map(Ordered::Commit));
        assert_eq!(crate::store::encode(&held).unwrap(), bytes);
    }
}
