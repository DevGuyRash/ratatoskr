//! A space whose server is gone with its stores (PRD §§7.7, 18.4). One member's device rebuilds the
//! inspection from what it holds. Every other device checks that against its own copy, and nobody
//! goes on whom any of them knows to be removed.
use super::{Devices, fresh, refused};
use crate::{Endpoint, Result, endpoint::Ctx, receive, sequencer, space, store::kind};
use rtk_broker::succession::{
    HistoryGap, Offer, Proposal, commitment,
    fresh::{HomeCheck, Plan},
    lost::{LostKeys, LostReport, LostSpace, Rebuilt},
};
use rtk_crypto::VerifyingKey;
use rtk_proto::{BrokerId, DeviceCertificate, JournalHead, Scope, Signed};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, SpaceId};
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
    pub(crate) fn of(plan: &Plan) -> Option<Self> {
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

/// The offer's rules and devices, if they are this device's own. Only who belongs may differ:
/// somebody can have left in a stretch that not everybody got.
pub(super) fn membership(
    ctx: &Ctx<'_>,
    offer: &Offer,
    own: &rtk_broker::SpacePolicy,
    here: &Devices,
    (policy, devices, _): Rebuilt,
) -> Result<(
    rtk_broker::SpacePolicy,
    Devices,
    rtk_delivery::SuccessionStatement,
)> {
    let offered = &offer.lost.as_ref().ok_or(Outcome::Fenced)?.policy;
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
    let slot = super::own_slot(ctx, offer.proposal.space)?;
    if common(own) != common(offered)
        || devices.get(&slot) != here.get(&slot)
        || here
            .iter()
            .any(|(slot, held)| devices.get(slot).is_some_and(|other| other != held))
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let statement = super::statement_for(&offer.proposal, &policy, &devices, offer.checked_at)?;
    Ok((policy, devices, statement))
}

/// Who goes on after a loss: nobody whom this device or the lost server's journal knows to be
/// removed or revoked. Without a choice, everybody else. `None` where the stores survived.
pub(super) fn going_on(
    ctx: &mut Ctx<'_>,
    offer: &Offer,
    all: &BTreeSet<PrincipalId>,
    chosen: Option<&BTreeSet<PrincipalId>>,
) -> Result<Option<BTreeSet<PrincipalId>>> {
    let Some((_, _, revoked)) = offer.rebuilt().map_err(refused)? else {
        return Ok(chosen.cloned());
    };
    let here: BTreeSet<_> = super::own_devices(ctx, offer.proposal.space)?
        .values()
        .map(|(person, _)| *person)
        .collect();
    let stays = |person: &PrincipalId| here.contains(person) && !revoked.contains(person);
    match chosen {
        Some(chosen) if !chosen.iter().all(stays) => Err(HistoryGap::RevokedMember.into()),
        Some(chosen) => Ok(Some(chosen.clone())),
        None => Ok(Some(all.iter().copied().filter(stays).collect())),
    }
}

/// The key that vouches for the organizer's device. Where the organizer's home was the lost server
/// itself, no home answers, and the operator who took over looked at the device.
pub(crate) fn home_key(
    ctx: &Ctx<'_>,
    offer: &Signed<Offer>,
    check: &Signed<HomeCheck>,
    home: VerifyingKey,
) -> Result<VerifyingKey> {
    let Some(lost) = check.statement.lost else {
        return Ok(home);
    };
    let proposal = &offer.statement.proposal;
    if offer.statement.lost.is_none()
        || *proposal.previous.as_bytes() != lost
        || BrokerId::from_key(&crate::server_keys::newest(ctx.tx, home)?) != proposal.previous
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(proposal.successor)
}

/// The deletions of `space` that this device can prove, for members whom the lost server had not
/// told yet. Each is signed by that server.
pub(super) fn deletions(
    ctx: &Ctx<'_>,
    space: SpaceId,
    through: Seq,
) -> Result<Vec<Signed<rtk_proto::Tombstone>>> {
    let mut held: Vec<Signed<rtk_proto::Tombstone>> = ctx
        .tx
        .scan::<Signed<rtk_proto::Tombstone>>("burn-tombstone", space.as_bytes())?
        .into_iter()
        .map(|(_, tombstone)| tombstone)
        .filter(|tombstone| tombstone.statement.seq <= through)
        .collect();
    // The newest are the ones that somebody may have missed.
    held.sort_by_key(|tombstone| std::cmp::Reverse(tombstone.statement.time));
    held.truncate(1024);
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
    /// gives the others the most to check.
    pub async fn rebuild_lost(
        &self,
        space: SpaceId,
        successor: VerifyingKey,
    ) -> Result<Signed<LostReport>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if ctx.delegate.is_some() || crate::contradiction::device_lost(ctx.tx)? {
                return Err(Outcome::Fenced.into());
            }
            let policy: rtk_broker::SpacePolicy = ctx
                .tx
                .get(crate::join::BROKER_POLICY, space.as_bytes())?
                .ok_or(Outcome::PolicyInputStale)?;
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

    /// What was lost with the server that `space` went on from, for a conversation opened without
    /// its stores.
    pub async fn lost_with_server(&self, space: SpaceId) -> Result<Option<Losses>> {
        self.run(move |ctx| {
            Ok(fresh::live(ctx.tx, space)?.and_then(|active| Losses::of(&active.plan)))
        })
        .await
    }

    /// Whether later messages wait behind a gap that a lost server can't close.
    pub async fn waits_behind_gap(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| ctx.tx.any_with_prefix(kind::AHEAD, space.as_bytes()))
            .await
    }
}
