//! A space whose server is gone with its stores (PRD §§7.7, 18.4). One member's device rebuilds the
//! inspection from what it holds. Every other device checks that against its own copy, and nobody
//! goes on whom any of them knows to be removed.
use super::{Devices, fresh, past, refused};
use crate::{Endpoint, Result, endpoint::Ctx, receive, sequencer, space};
use rtk_broker::succession::{
    HistoryGap, Offer, Proposal, commitment,
    fresh::{Certificate, HomeCheck, LaterChange, Plan},
    lost::{LostKeys, LostReport, LostSpace, Rebuilt},
};
use rtk_crypto::VerifyingKey;
use rtk_proto::{BrokerId, DeviceCertificate, JournalHead, Scope, Signed};
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};

/// What the members lose with the stores, for whoever decides or looks it up later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Losses {
    /// Positions after the agreed one that somebody still had.
    pub messages: u64,
    /// The lost server's own record of who and what was revoked or deleted was read.
    pub journal: bool,
}

impl Losses {
    pub fn of(plan: &Plan) -> Option<Self> {
        Some(Self {
            messages: plan.end.0.saturating_sub(plan.statement.anchor.seq.0),
            journal: plan.lost?,
        })
    }
}

impl std::fmt::Display for Losses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The old server is gone with everything it stored. Files: a file that no member downloaded is gone, and nobody can fetch one from the old conversation any more. ")?;
        match self.messages {
            0 => f.write_str("Messages: nobody here holds one after the agreed point. Messages that the old server took and delivered to none of you are gone. ")?,
            n => write!(f, "Messages: {n} after the agreed point that only some of you got do not count any more, and messages delivered to none of you are gone. ")?,
        }
        f.write_str("Deletions: one that the old server had not delivered yet may be missing on some devices. Delete it again in the new conversation if it matters. ")?;
        f.write_str(if self.journal {
            "Removals: the old server's own record was still readable, and everybody it revoked stays out. "
        } else {
            "Removals: the old server's own record could not be read. If somebody was removed shortly before the loss and nobody here knows of it, they would still be listed below. Check the names. "
        })?;
        f.write_str("Spending limits start at zero until an administrator sets them again. Outside actions that were still running count as unknown. Check them before you repeat one.")
    }
}

/// The offer's rules and devices, if they are this device's own at the position they describe. Only
/// who belongs may differ: somebody can have left in a stretch that not everybody got.
pub(super) fn membership(
    ctx: &Ctx<'_>,
    offer: &Offer,
    record: &space::SpaceRecord,
    here: &Devices,
    (policy, devices, _): Rebuilt,
) -> Result<(
    rtk_broker::SpacePolicy,
    Devices,
    rtk_delivery::SuccessionStatement,
)> {
    let space = record.space;
    let lost = offer.lost.as_ref().ok_or(Outcome::Fenced)?;
    let here_at = lost.rules_at.min(record.cursor);
    let sealed = past::sealed_at(ctx.tx, record, here_at)?;
    let own = past::server_at(ctx.tx, space, here_at)?.ok_or(Outcome::PolicyInputStale)?;
    still_named(ctx, record, offer.proposal.successor)?;
    let common = |policy: &rtk_broker::SpacePolicy| {
        let mut policy = policy.clone();
        let both = |person: &PrincipalId| {
            [here, &devices]
                .iter()
                .all(|roster| roster.values().any(|(p, _)| p == person))
        };
        policy.assignments.retain(|person, _| both(person));
        policy.wake_limits.retain(|person, _| both(person));
        policy
    };
    if past::digest(&sealed)? != lost.rules
        || common(&own) != common(&lost.policy)
        || own.succession != sealed.policy.succession
        || own.lock != space::admission_lock(&sealed.group)
    {
        // A device that is behind the description can only speak for where it stands.
        return Err(if record.cursor < lost.rules_at {
            let position = record.cursor.0;
            HistoryGap::Rules { position }
        } else {
            past::earlier(ctx.tx, space, lost.rules_at)?
        }
        .into());
    }
    let slot = super::own_slot(ctx, space)?;
    if devices.get(&slot) != here.get(&slot)
        || here
            .iter()
            .any(|(slot, held)| devices.get(slot).is_some_and(|other| other != held))
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let statement = super::statement_for(&offer.proposal, &policy, &devices, offer.checked_at)?;
    Ok((policy, devices, statement))
}

/// The newest rules known here still name the server that is to take over.
fn still_named(ctx: &Ctx<'_>, record: &space::SpaceRecord, successor: VerifyingKey) -> Result<()> {
    let line = crate::server_keys::line_to(ctx.tx, successor)?;
    match &record.policy.succession {
        Some(plan) if plan.allows(&line, successor).map_err(refused)? => Ok(()),
        _ => Err(HistoryGap::Withdrawn.into()),
    }
}

/// Who goes on after a loss: nobody whom this device or the lost server's journal knows to be
/// removed or revoked. Without a choice, everybody else. `None` where the stores survived.
pub(super) fn going_on(
    ctx: &mut Ctx<'_>,
    offer: &Offer,
    all: &BTreeSet<PrincipalId>,
    chosen: Option<&BTreeSet<PrincipalId>>,
    (agreed, later): (Seq, &[past::Later]),
) -> Result<Option<BTreeSet<PrincipalId>>> {
    let Some((_, _, revoked)) = offer.rebuilt().map_err(refused)? else {
        return Ok(chosen.cloned());
    };
    let here: BTreeSet<_> = super::own_devices(ctx, offer.proposal.space)?
        .values()
        .map(|(person, _)| *person)
        .collect();
    let record = space::load(ctx.tx, offer.proposal.space)?;
    let then = past::sealed_at(ctx.tx, &record, agreed)?.policy;
    let (gone, _) = past::gone(later);
    let stays = |person: &PrincipalId| {
        here.contains(person)
            && then.rights.contains_key(person)
            && !revoked.contains(person)
            && !gone.contains(person)
    };
    match chosen {
        Some(chosen) if !chosen.iter().all(stays) => Err(HistoryGap::RevokedMember.into()),
        Some(chosen) => Ok(Some(chosen.clone())),
        None => Ok(Some(all.iter().copied().filter(stays).collect())),
    }
}

/// The key that vouches for the organizer's device. Where the organizer's home was the lost server
/// itself, no home answers, and the operator who took over looked at the device. That word counts
/// only for the device that everybody agreed to, which all of them already knew in the old space.
pub(crate) fn home_key(
    ctx: &mut Ctx<'_>,
    plan: &Plan,
    certificate: &Certificate,
    check: &Signed<HomeCheck>,
    home: VerifyingKey,
) -> Result<VerifyingKey> {
    let Some(lost) = check.statement.lost else {
        return Ok(home);
    };
    let offer = &certificate.offer.statement;
    let proposal = &offer.proposal;
    if offer.lost.is_none()
        || *proposal.previous.as_bytes() != lost
        || BrokerId::from_key(&crate::server_keys::newest(ctx.tx, home)?) != proposal.previous
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let device = fresh::agreed_device(ctx, plan.destination, plan.organizer)?;
    if check.statement.device != device {
        return Err(Outcome::NotAdmitted.into());
    }
    // Entering the new space checked the device already, and closed the old one.
    // Whoever took over can have replaced its key between that check and the opening.
    let signer = crate::server_keys::of_kept(ctx.tx, proposal.successor, check)?;
    if fresh::live(ctx.tx, plan.destination)?.is_some() {
        return Ok(signer);
    }
    let at = plan.statement.anchor.seq;
    let later = fresh::agreed_later(offer, &certificate.ballots, at)?.unwrap_or_default();
    let (_, gone) = past::gone(&later);
    was_here(ctx, offer, (plan.organizer, device), at, &gone)?;
    Ok(signer)
}

/// Whether `device` was in the old space at the agreed position with the key it has now, here and in
/// the description that the operator signed, and nobody showed its removal since. Without the old
/// server nobody can answer for a newer device.
pub(super) fn was_here(
    ctx: &mut Ctx<'_>,
    offer: &Offer,
    (person, device): (PrincipalId, DeviceId),
    agreed: Seq,
    gone: &BTreeSet<DeviceId>,
) -> Result<()> {
    let space = offer.proposal.space;
    let slot = crate::chain::slot(ctx.tx, space, person, device)?;
    let described = offer.lost.as_ref().ok_or(Outcome::Fenced)?.devices();
    let here = super::own_devices(ctx, space)?;
    let (here, described) = (here.get(&slot), described.get(&slot));
    let keyed = match here {
        Some((_, key)) => crate::chain::key_since(ctx.tx, space, slot, key)?,
        None => None,
    };
    let stood = Stood {
        here,
        described,
        joined: crate::acknowledgment::member_since(ctx.tx, space, slot)?,
        keyed,
        gone: gone.contains(&slot),
    };
    if !stood.at(person, agreed) {
        return Err(HistoryGap::NewDevice { device }.into());
    }
    Ok(())
}

/// What is known of one place in the old space.
struct Stood<'a> {
    /// Who has it, with which key: on this device, and in the description that the operator signed.
    here: Option<&'a (PrincipalId, VerifyingKey)>,
    described: Option<&'a (PrincipalId, VerifyingKey)>,
    /// Since when the device is in the space. Absent for one that was there before this device.
    joined: Option<Seq>,
    /// Since when it has this key.
    keyed: Option<Seq>,
    /// Somebody showed that it was removed after the agreed position.
    gone: bool,
}

impl Stood<'_> {
    /// Whether the device of `person` had this place, with this key, at `agreed` and ever since.
    fn at(&self, person: PrincipalId, agreed: Seq) -> bool {
        self.here.is_some_and(|(owner, _)| *owner == person)
            && self.described == self.here
            && !self.gone
            && self.joined.is_none_or(|since| since <= agreed)
            && self.keyed.is_some_and(|since| since <= agreed)
    }
}

/// Deletion times from after the agreed position count for what the old space keeps here.
pub(super) fn apply_deadlines(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    rules: &[rtk_retention::policy::Tightening],
) -> Result<()> {
    let mut record = space::load(ctx.tx, space)?;
    let new: Vec<_> = rules
        .iter()
        .filter(|rule| !record.policy.tightenings.contains(rule))
        .copied()
        .collect();
    if new.is_empty() {
        return Ok(());
    }
    crate::backup::tighten(ctx.tx, space, &new)?;
    crate::archive::tighten(ctx.tx, space, &new)?;
    record.policy.tightenings.extend(new.iter().copied());
    space::store(ctx.tx, &record)?;
    for rule in new {
        crate::dispatch::schedule_tightening(ctx.tx, space, rule)?;
    }
    Ok(())
}

/// What was lost and what became of later changes, for whoever looks it up in the new space.
pub(super) fn told(ctx: &Ctx<'_>, plan: &Plan) -> Result<Option<String>> {
    let Some(losses) = Losses::of(plan) else {
        return Ok(None);
    };
    let mut text = losses.to_string();
    text.push_str(&changes(&plan.later));
    text.push_str(&unheard(&plan.unheard));
    if let Some(active) = fresh::live(ctx.tx, plan.destination)?
        && active
            .receipt
            .statement
            .opening
            .statement
            .home
            .statement
            .lost
            .is_some()
    {
        text.push_str(&format!(
            " The old server was also the home of {}. In its place the operator of server {} vouched for the device that all of you already knew.",
            plan.organizer,
            crate::ceremony::hex(plan.statement.new_broker.as_bytes()),
        ));
    }
    Ok(Some(text))
}

/// Who was not heard, and what that means for the others.
pub(crate) fn unheard(people: &BTreeSet<PrincipalId>) -> String {
    if people.is_empty() {
        return String::new();
    }
    let names: Vec<_> = people.iter().map(ToString::to_string).collect();
    format!(
        " Not heard: {}. Nobody waits for them. If one of them later shows a change that takes something away, it still counts in the new conversation.",
        names.join(", ")
    )
}

/// The changes after the agreed point, in the order in which they count.
pub(crate) fn changes(later: &[LaterChange]) -> String {
    let mut text = String::new();
    for (applied, intro) in [
        (
            true,
            " Changes after the agreed point that take something away stay in force:",
        ),
        (
            false,
            " Other changes after the agreed point do not come along. An administrator can make them again in the new conversation:",
        ),
    ] {
        let list: Vec<_> = later
            .iter()
            .filter(|change| change.applied == applied)
            .map(|change| {
                let people: Vec<_> = change.known_to.iter().map(ToString::to_string).collect();
                format!(
                    "position {}, {} (known to {})",
                    change.position.0,
                    change.text,
                    people.join(", ")
                )
            })
            .collect();
        if !list.is_empty() {
            text.push_str(&format!("{intro} {}.", list.join("; ")));
        }
    }
    text
}

/// One agreement has to fit into the text that a person passes on.
const DELETIONS: usize = 384 * 1024;

/// The deletions of `space` that this device can prove, for members whom the lost server had not
/// told yet. Each is signed by that server.
pub(super) fn deletions(
    ctx: &Ctx<'_>,
    space: SpaceId,
    through: Seq,
) -> Result<Vec<Signed<rtk_proto::Tombstone>>> {
    // A device takes the deletions before the messages, so nobody who has the agreed position can
    // have missed one from long before it.
    let since = receive::shown(ctx.tx, space, through)?.map_or(Timestamp::from_millis(0), |at| {
        Timestamp::from_millis(
            at.statement
                .delivered_at
                .as_millis()
                .saturating_sub(DurationMs::from_days(1).as_millis()),
        )
    });
    let mut held: Vec<Signed<rtk_proto::Tombstone>> = ctx
        .tx
        .scan::<Signed<rtk_proto::Tombstone>>("burn-tombstone", space.as_bytes())?
        .into_iter()
        .map(|(_, tombstone)| tombstone)
        .filter(|tombstone| tombstone.statement.seq <= through && tombstone.statement.time >= since)
        .collect();
    // The newest are the ones that somebody may have missed.
    held.sort_by_key(|tombstone| std::cmp::Reverse(tombstone.statement.time));
    let mut size = 0;
    for (count, tombstone) in held.iter().enumerate() {
        size += rtk_codec::to_vec(tombstone)?.len();
        if size > DELETIONS {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Control,
                "more deletions since the agreed position than one agreement can carry, the newest go",
                space,
                count = held.len(),
                limit = count
            );
            held.truncate(count);
            break;
        }
    }
    Ok(held)
}

/// Apply what the other members proved deleted, before anything of the new conversation is shown.
pub(super) fn apply_deletions<'a>(
    ctx: &mut Ctx<'_>,
    offer: &Offer,
    shown: impl Iterator<Item = &'a Signed<rtk_proto::Tombstone>>,
) -> Result<()> {
    let Some(lost) = &offer.lost else {
        return Ok(());
    };
    let space = offer.proposal.space;
    for tombstone in shown {
        if tombstone.statement.signed_header.statement.space == space {
            crate::facts::apply_shown_tombstone(ctx, tombstone)?;
        }
    }
    for notice in lost.journal.iter().flat_map(|found| &found.burned) {
        crate::facts::record_burn_notice_only(ctx, notice)?;
    }
    Ok(())
}

/// The signed certificates of everybody whom this device sees in `space`, by their place there.
fn certificates(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
) -> Result<BTreeMap<DeviceId, Signed<DeviceCertificate>>> {
    space::shown_roster(ctx, space)?
        .into_iter()
        .map(|cert| {
            let facts = crate::facts::load(ctx.tx, cert.principal)?;
            let signed = facts
                .iter()
                .flat_map(|facts| &facts.chain)
                .map(|entry| &entry.certificate)
                .find(|signed| signed.statement == cert)
                .ok_or(Outcome::PolicyInputStale)?
                .clone();
            let slot = crate::chain::slot(ctx.tx, space, cert.principal, cert.device)?;
            Ok((slot, signed))
        })
        .collect()
}

impl Endpoint {
    /// Rebuild what the stores of a lost server would have shown of `space`, for the operator of
    /// `successor`, one of the servers named before the loss. Whoever was there from the beginning
    /// gives the others the most to check. The rules are the ones at `through`, which is the end of
    /// this device's copy unless the others know of different ones there.
    pub async fn rebuild_lost(
        &self,
        space: SpaceId,
        successor: VerifyingKey,
        through: Option<Seq>,
    ) -> Result<Signed<LostReport>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if ctx.delegate.is_some() || crate::contradiction::device_lost(ctx.tx)? {
                return Err(Outcome::Fenced.into());
            }
            still_named(ctx, &record, successor)?;
            let rules_at = through.unwrap_or(record.cursor).min(record.cursor);
            if rules_at < record.joined_at {
                return Err(HistoryGap::Governance {
                    position: rules_at.0,
                }
                .into());
            }
            let rules = past::digest(&past::sealed_at(ctx.tx, &record, rules_at)?)?;
            let policy =
                past::server_at(ctx.tx, space, rules_at)?.ok_or(Outcome::PolicyInputStale)?;
            let signers = fresh::signers(ctx, &record)?;
            let first = record.joined_at.max(Seq(1));
            let mut items = Vec::new();
            for position in first.0..=record.cursor.0 {
                let signed = receive::shown(ctx.tx, space, Seq(position))?
                    .ok_or(HistoryGap::Unverified { position })?;
                let at = sequencer::verify_item(ctx, &signed)?;
                let changed = receive::message(ctx.tx, space, at.seq)?.is_some_and(|row| {
                    row.header.statement.op_class == rtk_types::OpClass::Membership
                });
                items.push((commitment(at).map_err(refused)?, changed || at.seq == first));
            }
            let unseen = Seq(first.0 - 1);
            let (pages, history) = Proposal::paged(unseen, items.into_iter()).map_err(refused)?;
            let scope = Scope::Space(space);
            let generation = crate::facts::sequencer_generation(ctx.tx, space)?
                .unwrap_or(rtk_types::Generation(1));
            let head = JournalHead {
                generation,
                ..JournalHead::genesis(scope)
            };
            let roster = certificates(ctx, space)?;
            let mut lost = LostSpace {
                rules_at,
                rules,
                policy,
                roster,
                keys: LostKeys::from(&signers),
                journal: None,
            };
            let (checked, devices) = lost.electorate(ctx.now).map_err(refused)?;
            lost.policy.succession.clone_from(&checked.succession);
            let plan = checked.succession.as_ref().ok_or(Outcome::PolicyDenied)?;
            let (eligible, required) = plan
                .quorum(&checked.lock)
                .and_then(|quorum| Ok(quorum.required()?))
                .map_err(refused)?;
            let proposal = Proposal {
                selection: rtk_delivery::VoterSelection {
                    voters: eligible.into_iter().take(required).collect(),
                    attempt: 0,
                },
                space,
                previous: BrokerId::from_key(&signers.current),
                successor,
                authority: head,
                evidence: head,
                pages,
                history,
                changes: [signers.current, successor]
                    .into_iter()
                    .map(|key| crate::server_keys::line_to(ctx.tx, key))
                    .filter(|line| !matches!(line, Ok(line) if line.is_empty()))
                    .collect::<Result<_>>()?,
                custody_page: Vec::new(),
                rebuilt: Some(unseen),
            };
            proposal.statement(&checked, &devices).map_err(refused)?;
            let report = LostReport {
                device: super::own_slot(ctx, space)?,
                at: ctx.now,
                epoch: crate::recovery_evidence::one_space(ctx, space)?
                    .epochs
                    .first()
                    .map_or(0, |(_, epoch)| *epoch),
                proposal,
                space: lost,
            };
            Ok(Signed::sign(report, ctx.inner.keys().signing())?)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nobody can answer any more for a device that came, or changed its key, after the position
    /// that the members agree on.
    #[test]
    fn only_a_device_that_stood_at_the_agreed_position_goes_on() {
        let key = |seed| {
            let mut rng = rtk_crypto::SeededRng::from_seed([seed; 32]);
            rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device).verifying_key()
        };
        let [person, other] = [1, 2].map(|n| PrincipalId::from_bytes([n; 16]));
        let (now, before) = ((person, key(1)), (person, key(2)));
        let stood = || Stood {
            here: Some(&now),
            described: Some(&now),
            joined: Some(Seq(5)),
            keyed: Some(Seq(7)),
            gone: false,
        };
        let at = |stood: Stood<'_>| stood.at(person, Seq(7));
        assert!(at(stood()));
        assert!(at(Stood {
            joined: None,
            ..stood()
        }));
        assert!(!stood().at(other, Seq(7)), "the place of somebody else");
        assert!(!stood().at(person, Seq(6)), "a key from afterwards");
        let refused = [
            Stood {
                joined: Some(Seq(8)),
                ..stood()
            },
            Stood {
                keyed: None,
                ..stood()
            },
            Stood {
                here: None,
                ..stood()
            },
            Stood {
                described: Some(&before),
                ..stood()
            },
            Stood {
                described: None,
                ..stood()
            },
            Stood {
                gone: true,
                ..stood()
            },
        ];
        assert!(refused.into_iter().all(|stood| !at(stood)));
    }
}
