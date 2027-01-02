//! The devices, keys and recovery code that an endpoint holds of a principal, derived from the
//! principal's identity journal (PRD §4.3, §4.6, §7.6).
//!
//! Members read the same journal, in pages that end at different places, and each of them also hears of
//! changes before the journal has them, or of later entries first. So what is held is never the result
//! of what came when. It is derived again whenever something was added:
//!
//! 1. The entries that were read, in their order, from the principal's first device on. An entry that
//!    does not check is tried again once a later one brought the one thing it waits for, and counts
//!    there. No date decides that order. What a device that came through a contested recovery signs
//!    after the objection counts for nothing. Everybody who read as far has this alike.
//! 2. Behind that, as if the journal had it next, what this endpoint was told and no entry says: by a
//!    card, by a space, or by this device itself. It counts as long as it checks there. It never makes
//!    an entry count that the journal alone refuses. With it come the entries heard of ahead of what
//!    was read.
//!
//! What was told is no record of its own: it is what is held and stands in no entry. What does not fit
//! any more is dropped, and counts once the journal has it.
//!
//! Each batch reads and replays the whole journal. Single notices can therefore cost quadratic
//! work in total. Indexes avoid searching the prefix for each ordinary change. Late objections, a void
//! recovery code and changes learned outside the journal can require extra passes.

use crate::Result;
use crate::device_changes::ByCertificate;
use crate::endpoint::Ctx;
use crate::facts::{self, ChainEntry, PrincipalFacts};
use crate::first_code::Why;
use crate::identity_journal::{entries, is_own, read_through};
use crate::identity_recovery::Ignored;
use rtk_env::log::{Step, note};
pub(crate) use rtk_identity::history::Told;
use rtk_identity::history::{History, IgnoredRecovery, Known};
use rtk_identity::{
    ContestedDevices, DeviceSetChange, IdentityEvent, IdentityRecord, JournalIndex,
    JournaledIdentity,
};
use rtk_proto::Admitter;
use rtk_types::{DeviceId, Outcome, PrincipalId};
use std::collections::{BTreeSet, HashMap};

/// The principals whose history here was derived from all that is held of their journal. What an
/// earlier version kept has no such mark, and nor has a history that could not be derived: the next
/// read of the journal tries again.
const DERIVED: &str = "device-history-derived-v3";

/// Whether what is held of `principal` was derived from all that is held of their journal.
pub(crate) fn derived(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    ctx.tx.exists(DERIVED, principal.as_bytes())
}

/// Whether `event` has a say about its principal's devices: it changes them, or objects to a recovery.
pub(crate) fn decides(event: &IdentityEvent) -> bool {
    matches!(event, IdentityEvent::Record(record) if changes(record) || objects(record))
}

fn changes(record: &IdentityRecord) -> bool {
    matches!(
        record,
        IdentityRecord::DeviceSet(_)
            | IdentityRecord::Settlement(_)
            | IdentityRecord::Recovery { .. }
    )
}

fn objects(record: &IdentityRecord) -> bool {
    matches!(
        record,
        IdentityRecord::DeviceVeto(_) | IdentityRecord::RecoveryVeto(_)
    )
}

/// A space carried `change` of its principal's devices before the journal has it, or this device made
/// it: take it on behind what the journal says. One that does not check there is left out.
pub(crate) fn hear(ctx: &Ctx<'_>, change: DeviceSetChange) -> Result<()> {
    hear_all(ctx, change.principal(), vec![change])
}

/// [`hear`] of several changes of `principal`'s devices at once, in an order in which they check.
pub(crate) fn hear_all(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    changes: Vec<DeviceSetChange>,
) -> Result<()> {
    let Some(held) = facts::load(ctx.tx, principal)? else {
        return Ok(());
    };
    let told: Vec<_> = (changes.into_iter())
        .filter(|change| {
            // Whom the recovery code admitted comes in with its announcement alone, which opens the
            // window to object (§4.6).
            let recovered = matches!(
                change,
                DeviceSetChange::Admitted { certificate, .. }
                    if matches!(certificate.statement.admitted_by, Admitter::RecoverySigner(_))
            );
            !recovered && change.principal() == principal && !has(&held, change)
        })
        .map(|change| Told {
            change,
            follows: None,
        })
        .collect();
    if told.is_empty() {
        return Ok(());
    }
    derive(ctx, principal, read_through(ctx, principal)?, told.clone())?;
    let held = facts::load(ctx.tx, principal)?.ok_or(Outcome::NotAdmitted)?;
    if told.iter().any(|told| !has(&held, &told.change)) {
        note!(
            Refused,
            Step::Admission,
            "a device-set change that was told did not check",
            principal,
            told = told.len()
        );
    }
    Ok(())
}

/// How `device` came by the key it has, for somebody who knows its principal's first device: its
/// admission and that of whoever admitted it, and what keys these had, in an order in which they check.
pub(crate) fn lineage(facts: &PrincipalFacts, device: DeviceId) -> Vec<DeviceSetChange> {
    let mut line = BTreeSet::new();
    let mut next = Some(device);
    while let Some(device) = next.filter(|device| line.insert(*device)) {
        next =
            facts
                .entry(device)
                .and_then(|entry| match entry.certificate.statement.admitted_by {
                    Admitter::Device(admitter) => Some(admitter),
                    _ => None,
                });
    }
    told_in(facts)
        .into_iter()
        .map(|told| told.change)
        .filter(|change| match change {
            DeviceSetChange::Admitted { certificate, .. } => {
                line.contains(&certificate.statement.device)
            }
            DeviceSetChange::KeyRotated { rotation, .. } => line.contains(&rotation.device),
            _ => false,
        })
        .collect()
}

/// Take on `card`, what somebody showed of a principal. It has to check by itself. `record` verifies
/// and keeps its credential and its evidence, and all of it for somebody not known here. What it says
/// of the devices beyond what is held was told ([`hear`]). A card that says less than what is held, and
/// one with another first device or first code, is `policy-input-stale`.
pub(crate) fn take_card(
    ctx: &Ctx<'_>,
    mut card: PrincipalFacts,
    record: impl FnOnce(PrincipalFacts) -> Result<()>,
) -> Result<()> {
    let principal = card.principal();
    let org = card.credential.statement.org;
    let held = facts::load(ctx.tx, principal)?;
    let Some(held) = held.filter(|held| held.credential.statement.org == org) else {
        record(card)?;
        // Something of the journal may have been heard before anybody showed whose it is.
        return derive(ctx, principal, read_through(ctx, principal)?, Vec::new());
    };
    if card.too_long() {
        return Err(Outcome::Malformed.into());
    }
    rtk_identity::history::DeviceLists::check_limits(
        &card.chain,
        card.recovery_changes.len(),
        &card.rotations,
    )?;
    card.keep_first_code(&held)?;
    if card.chain.first() != held.chain.first() || card.recovery_key != held.recovery_key {
        return Err(Outcome::PolicyInputStale.into());
    }
    let (said, known) = (told_in(&card), told_in(&held));
    let lists = held.device_lists();
    let here = Known::of(&lists);
    let new: Vec<_> = (said.into_iter())
        .filter(|told| !here.has(&lists, &told.change))
        .collect();
    if !new.is_empty() {
        card.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    }
    let shown_lists = card.device_lists();
    let shown = Known::of(&shown_lists);
    let less = known
        .iter()
        .any(|told| !shown.has(&shown_lists, &told.change));
    record(PrincipalFacts {
        credential: card.credential,
        authority: card.authority,
        kt: card.kt,
        ..held
    })?;
    if !new.is_empty() {
        let through = read_through(ctx, principal)?;
        derive(ctx, principal, through, new.clone())?;
    }
    let held = facts::load(ctx.tx, principal)?.ok_or(Outcome::NotAdmitted)?;
    let lists = held.device_lists();
    let here = Known::of(&lists);
    if (less || !new.is_empty()) && !new.iter().any(|told| here.has(&lists, &told.change)) {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}

/// Derive what is held of `principal` from the entries held of their journal, which this endpoint read
/// in order through `through`, and from what it was told, with `told` beside.
///
/// While the root of their org cannot be used nothing can be checked. Then what is held stays, and the
/// next read of the journal tries again.
pub(crate) fn derive(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    through: u64,
    told: Vec<Told>,
) -> Result<()> {
    let Some(held) = facts::load(ctx.tx, principal)? else {
        return Ok(());
    };
    ctx.tx.delete(DERIVED, principal.as_bytes())?;
    let own = is_own(ctx, principal)?;
    let mut journal = entries(ctx.tx, principal, own)?;
    // Count records read, entries inspected during replay and reconciliation,
    // and changes submitted to final validation, across the entire derivation.
    let mut visits = journal.len();
    let first = crate::first_code::in_force(ctx, &held, &journal)?;
    // What an objection leads to also depends on who held the controllers.
    if !journal.iter().filter_map(record_in).any(|r| {
        matches!(r, IdentityRecord::DeviceSet(DeviceSetChange::RecoveryRotated{rotation,..}) if rotation.statement.controllers.is_some()) ||
        matches!(r, IdentityRecord::BindingEvidence{..} | IdentityRecord::BindingRevocation{..}) || objects(r)
            || matches!(
                r,
                IdentityRecord::Posture {status:Some(_),..} | IdentityRecord::DeviceStanding(_)
                    | IdentityRecord::Recovery {
                        controllers: Some(_),
                        ..
                    }
            )
    }) {
        journal.retain(|entry| decides(&entry.event));
    }
    let start = PrincipalFacts {
        chain: held.chain.iter().take(1).cloned().collect(),
        recovery_key: first.binding.as_ref().map(|binding| binding.statement.key),
        recovery_binding: first.binding,
        recovery_changes: Vec::new(),
        removals: Vec::new(),
        rotations: Vec::new(),
        ..held.clone()
    };
    let trust = &ctx.inner.trust;
    let set = facts::verify_held(ctx.tx, trust, &start, ctx.now, ctx.now)
        .and_then(|_| start.device_set_with_trust(ctx.tx, ctx.now, trust));
    let set = match crate::receive::verdict(set)? {
        Ok(set) => set,
        Err(outcome) => {
            note!(
                Warn,
                Step::Admission,
                "the first device of an identity does not check now, so its journal is not followed",
                principal,
                outcome
            );
            return Ok(());
        }
    };
    let index = JournalIndex::of(&journal);
    let first_device = start.chain.first().ok_or(Outcome::NotAdmitted)?.clone();
    let start_history = History::new(
        set,
        first_device,
        held.credential.statement.objection_windows.clone(),
        ctx.now,
        first.contradicted,
        &index,
    );

    let read = journal.partition_point(|entry| entry.position <= through);
    let mut contested = ContestedDevices::default();
    let root =
        crate::receive::verdict(crate::trust::root(ctx, held.credential.statement.org))?.ok();
    let journaled = start_history.follow(
        &journal[..read],
        &mut contested,
        held.credential.statement.controller_set.as_ref(),
        root.as_ref(),
    )?;
    visits += read;
    for record in journal[..read].iter().filter_map(record_in) {
        if matches!(record, IdentityRecord::Recovery { .. })
            && !journaled.has(record)
            && let Some(why) = journaled.ignored(record)
        {
            let why = match why {
                IgnoredRecovery::NoCode => first.why_none,
                why => Why::Checked(why),
            };
            if let Some(ignored) = Ignored::of(record, why) {
                ignored.say(ctx)?;
            }
        }
    }

    let lost = crate::identity_recovery::overtaken(ctx, principal, &journaled)?;
    let mut beside: Vec<Told> = Vec::new();
    let mut there: HashMap<_, Vec<usize>> = HashMap::new();
    for told in told_in(&held).into_iter().chain(told) {
        visits += 1;
        let signature = told.change.signature();
        let mut entries = index.signed(&signature).filter_map(record_in);
        let same = there.entry(signature.to_bytes()).or_default();
        if !same.iter().any(|at| beside[*at] == told)
            && !entries.any(|record| says(record, &told.change))
            && !lost.iter().any(|record| says(record, &told.change))
        {
            same.push(beside.len());
            beside.push(told);
        }
    }
    // Whoever is held already goes on counting while the journal is read up to its recovery: it may be
    // this device.
    let known: BTreeSet<_> = held.chain.iter().map(device_of).collect();
    let (whole, left) = journaled.go_on(&journal, read, &known, beside, &mut contested)?;
    // A device of the principal itself hears of what it journals before it reads that.
    for entry in journal[read..].iter().filter(|_| !own) {
        visits += 1;
        if let Some(record) = record_in(entry).filter(|record| !whole.has(record))
            && let Some(waits) = Ignored::unread(record)
        {
            waits.say(ctx)?;
        }
    }
    if left > 0 {
        note!(
            Refused,
            Step::Admission,
            "something told of an identity does not fit its journal and does not count",
            principal,
            changes = left
        );
    }
    for lists in [whole.facts, journaled.facts] {
        let facts = PrincipalFacts {
            chain: lists.chain,
            removals: lists.removals,
            rotations: lists.rotations,
            recovery_changes: lists.recovery_changes,
            ..start.clone()
        };
        if facts != held {
            visits += facts.chain.len()
                + facts.removals.len()
                + facts.rotations.len()
                + facts.recovery_changes.len();
            if let Err(outcome) =
                crate::receive::verdict(facts::record_derived(ctx.tx, trust, ctx.now, facts))?
            {
                note!(
                    Error,
                    Step::Admission,
                    "a derived history of an identity did not check as a whole",
                    principal,
                    outcome
                );
                continue;
            }
        }
        if through == read_through(ctx, principal)? {
            ctx.tx.put(DERIVED, principal.as_bytes(), &())?;
        }
        break;
    }
    note!(
        Debug,
        Step::Admission,
        "derived the devices of an identity",
        principal,
        entries = journal.len(),
        steps = visits + index.steps()
    );
    Ok(())
}

/// Every change in `facts` behind the first device, in an order in which they check.
fn told_in(facts: &PrincipalFacts) -> Vec<Told> {
    let changes = ByCertificate::of(facts);
    let mut told = Vec::new();
    let mut tell = |change, follows| told.push(Told { change, follows });
    for (index, entry) in facts.chain.iter().enumerate() {
        if index > 0 {
            let change = DeviceSetChange::Admitted {
                proof: entry.proof.clone(),
                certificate: entry.certificate.clone(),
                signer: entry.signer,
            };
            tell(change, None);
        }
        let Some(after) = changes.after(index + 1) else {
            continue;
        };
        for held in &after.codes {
            let change = DeviceSetChange::RecoveryRotated {
                rotation: held.rotation.clone(),
                device_signature: held.device_signature,
                signer: held.signer,
            };
            tell(change, None);
        }
        for rotation in &after.keys {
            let change = DeviceSetChange::KeyRotated {
                principal: facts.principal(),
                rotation: (*rotation).clone(),
            };
            tell(change, Some(entry.certificate.clone()));
        }
        // What was decided before its device came was told then too.
        let there = (after.removals.iter()).filter(|held| held.signed_after.is_none());
        for held in there.chain(&after.ahead) {
            let change = DeviceSetChange::Removed {
                removal: held.removal.clone(),
                signer: held.signer,
            };
            tell(change, None);
        }
    }
    told
}

/// Whether `facts` have what `change` changes, by it or by another change.
fn has(facts: &PrincipalFacts, change: &DeviceSetChange) -> bool {
    let lists = facts.device_lists();
    Known::of(&lists).has(&lists, change)
}

/// Whether the journal has `told` by its entry `record`.
fn says(record: &IdentityRecord, told: &DeviceSetChange) -> bool {
    match record {
        IdentityRecord::DeviceSet(change) => change == told,
        IdentityRecord::Settlement(settlement) => settlement.changes().contains(told),
        IdentityRecord::Recovery {
            certificate, code, ..
        } => match told {
            DeviceSetChange::Admitted {
                certificate: told, ..
            } => certificate.as_ref() == Some(told),
            DeviceSetChange::RecoveryRotated { rotation, .. } => {
                code.as_ref().is_some_and(|code| code.rotation == *rotation)
            }
            _ => false,
        },
        _ => false,
    }
}

fn record_in(entry: &JournaledIdentity) -> Option<&IdentityRecord> {
    match &entry.event {
        IdentityEvent::Record(record) => Some(record),
        _ => None,
    }
}

fn device_of(entry: &ChainEntry) -> DeviceId {
    entry.certificate.statement.device
}
