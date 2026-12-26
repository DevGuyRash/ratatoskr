//! The devices, keys and recovery code that an endpoint holds of a principal, derived from the
//! principal's identity journal (PRD §4.3, §4.6, §7.6).
//!
//! Members read the same journal, in pages that end at different places, and each of them also hears of
//! changes before the journal has them, or of later entries first. So what is held is never the result
//! of what came when. It is derived again whenever something was added:
//!
//! 1. The entries that were read, in their order, from the principal's first device on. An entry that
//!    does not check is tried again after each later one that counts. What a device that came through a
//!    contested recovery signs after the objection counts for nothing. Everybody who read as far has
//!    this alike.
//! 2. Behind that, as if the journal had it next, what this endpoint was told and no entry says: by a
//!    card, by a space, or by this device itself. It counts as long as it checks there. It never makes
//!    an entry count that the journal alone refuses. With it come the entries heard of ahead of what
//!    was read.
//!
//! What was told is no record of its own: it is what is held and stands in no entry. What does not fit
//! any more is dropped, and counts once the journal has it.

use std::collections::BTreeSet;

use rtk_identity::{
    ContestedDevices, DeviceSet, DeviceSetChange, IdentityEvent, IdentityRecord, JournaledIdentity,
};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_types::{DeviceId, Outcome, PrincipalId, Timestamp};

use crate::device_changes::{KeysOfRemoved, check_of_removed};
use crate::endpoint::Ctx;
use crate::facts::{
    self, ChainEntry, DeviceRemoval, KeyRotationRecord, PrincipalFacts, RecoveryChange,
};
use crate::identity_journal::{entries, is_own, read_through};
use crate::identity_recovery::Ignored;
use crate::{Result, SdkError};

/// The principals whose history here was derived from all that is held of their journal. What an
/// earlier version kept has no such mark, and nor has a history that could not be derived: the next
/// read of the journal tries again.
const DERIVED: &str = "device-history-derived";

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
    let principal = change.principal();
    // Whom the recovery code admitted comes in with its announcement alone, which opens the window to
    // object (§4.6).
    if matches!(
        &change,
        DeviceSetChange::Admitted { certificate, .. }
            if matches!(certificate.statement.admitted_by, Admitter::RecoverySigner(_))
    ) || facts::load(ctx.tx, principal)?.is_none_or(|held| has(&held, &change))
    {
        return Ok(());
    }
    let told = Told {
        change,
        follows: None,
    };
    derive(
        ctx,
        principal,
        read_through(ctx, principal)?,
        vec![told.clone()],
    )?;
    if !facts::load(ctx.tx, principal)?.is_some_and(|held| has(&held, &told.change)) {
        tracing::info!(target: "rtk_sdk", %principal, "a device-set change that was told did not check");
    }
    Ok(())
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
    card.keep_first_code(&held);
    if card.chain.first() != held.chain.first()
        || card.recovery_key != held.recovery_key
        || card.recovery_binding != held.recovery_binding
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let (said, known) = (told_in(&card), told_in(&held));
    let new: Vec<_> = (said.into_iter())
        .filter(|told| !has(&held, &told.change))
        .collect();
    if !new.is_empty() {
        card.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    }
    let less = known.iter().any(|told| !has(&card, &told.change));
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
    if (less || !new.is_empty()) && !new.iter().any(|told| has(&held, &told.change)) {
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
    let first = crate::first_code::in_force(ctx, &held, &journal)?;
    journal.retain(|entry| decides(&entry.event));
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
            tracing::warn!(target: "rtk_sdk", %principal, %outcome, "the first device of an identity does not check now, so its journal is not followed");
            return Ok(());
        }
    };
    let start = History {
        facts: start,
        set,
        of_removed: KeysOfRemoved::new(),
        now: ctx.now,
        contradicted: first.contradicted,
    };

    let (read, ahead) =
        journal.split_at(journal.partition_point(|entry| entry.position <= through));
    let mut objections = Objections::of(ctx, &held, &journal)?;
    let (journaled, refused) = start.follow(read, &mut objections)?;
    for record in &refused {
        if let Some(ignored) = journaled.ignores(ctx, record)? {
            ignored.say(ctx)?;
        }
    }

    let said: Vec<_> = journal.iter().filter_map(record_in).collect();
    let mut beside = Vec::new();
    for told in told_in(&held).into_iter().chain(told) {
        if !beside.contains(&told) && !said.iter().any(|record| says(record, &told.change)) {
            beside.push(told);
        }
    }
    // Whoever is held already goes on counting while the journal is read up to its recovery: it may be
    // this device.
    let known: BTreeSet<_> = held.chain.iter().map(device_of).collect();
    let (whole, left) = journaled.go_on(ahead, read.len(), &known, beside, &mut objections)?;
    // A device of the principal itself hears of what it journals before it reads that.
    for entry in ahead.iter().filter(|_| !own) {
        if let Some(record) = record_in(entry).filter(|record| !whole.has(record))
            && let Some(waits) = Ignored::unread(record)
        {
            waits.say(ctx)?;
        }
    }
    if !left.is_empty() {
        tracing::info!(target: "rtk_sdk", %principal, changes = left.len(), "something told of an identity does not fit its journal and does not count");
    }
    for facts in [whole.facts, journaled.facts] {
        if facts != held
            && let Err(outcome) =
                crate::receive::verdict(facts::record_derived(ctx.tx, trust, ctx.now, facts))?
        {
            tracing::error!(target: "rtk_sdk", %principal, %outcome, "a derived history of an identity did not check as a whole");
            continue;
        }
        if through == read_through(ctx, principal)? {
            ctx.tx.put(DERIVED, principal.as_bytes(), &())?;
        }
        break;
    }
    Ok(())
}

/// A change of a principal's devices that no journal entry says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Told {
    change: DeviceSetChange,
    /// The certificate that a new key of a device followed where it was held or shown. An item that
    /// was sent before a later change is judged without that one, and with this key (§4.3).
    follows: Option<Signed<DeviceCertificate>>,
}

/// Every change in `facts` behind the first device, in an order in which they check.
fn told_in(facts: &PrincipalFacts) -> Vec<Told> {
    let mut told = Vec::new();
    for (index, entry) in facts.chain.iter().enumerate() {
        let position = index + 1;
        if index > 0 {
            told.push(DeviceSetChange::Admitted {
                certificate: entry.certificate.clone(),
                signer: entry.signer,
            });
        }
        let codes = facts.recovery_changes.iter();
        told.extend(
            codes
                .filter(|held| held.after_certificates == position)
                .map(|held| DeviceSetChange::RecoveryRotated {
                    rotation: held.rotation.clone(),
                    device_signature: held.device_signature,
                    signer: held.signer,
                }),
        );
        let keys = facts.rotations.iter();
        told.extend(
            keys.filter(|held| held.after_certificates == position)
                .map(|held| DeviceSetChange::KeyRotated {
                    principal: facts.principal(),
                    rotation: held.rotation.clone(),
                }),
        );
        let removals = facts.removals.iter();
        told.extend(
            removals
                .filter(|held| held.after_certificates == position)
                .map(|held| DeviceSetChange::Removed {
                    removal: held.removal.clone(),
                    signer: held.signer,
                }),
        );
    }
    let follows = |change: &DeviceSetChange| {
        let DeviceSetChange::KeyRotated { rotation, .. } = change else {
            return None;
        };
        let mut keys = facts.rotations.iter();
        let place = keys.find(|held| held.rotation == *rotation)?;
        let entry = facts.chain.get(place.after_certificates.checked_sub(1)?)?;
        Some(entry.certificate.clone())
    };
    let told = told.into_iter().map(|change| Told {
        follows: follows(&change),
        change,
    });
    told.collect()
}

/// Whether `facts` have what `change` changes, by it or by another change.
fn has(facts: &PrincipalFacts, change: &DeviceSetChange) -> bool {
    match change {
        DeviceSetChange::Admitted { certificate, .. } => {
            let mut chain = facts.chain.iter();
            chain.any(|held| held.certificate == *certificate)
        }
        DeviceSetChange::Removed { removal, .. } => {
            let mut removals = facts.removals.iter();
            removals.any(|held| held.removal.statement.device == removal.statement.device)
        }
        DeviceSetChange::KeyRotated { rotation, .. } => {
            let mut keys = facts.rotations.iter();
            keys.any(|held| held.rotation == *rotation)
        }
        DeviceSetChange::RecoveryRotated { rotation, .. } => {
            let mut codes = facts.recovery_changes.iter();
            codes.any(|held| held.rotation == *rotation)
        }
        // Settled before anything else (`crate::first_code`).
        DeviceSetChange::RecoveryBound { .. } => true,
    }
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

/// A principal's history and the device set it makes, taken further one change at a time.
#[derive(Clone)]
struct History {
    facts: PrincipalFacts,
    set: DeviceSet,
    of_removed: KeysOfRemoved,
    now: Timestamp,
    /// Whether the journal names another first recovery code than this endpoint was told. Then neither
    /// lets anybody in.
    contradicted: bool,
}

impl History {
    /// This history with every entry of `read` that counts, and the records that do not.
    fn follow<'a>(
        &self,
        read: &'a [JournaledIdentity],
        objections: &mut Objections<'_>,
    ) -> Result<(Self, Vec<&'a IdentityRecord>)> {
        // An objection can turn out to count only later, as where the entry that let its signer in
        // stands behind it. What stands between was taken on without it then, so all of it is taken
        // again with the objection known.
        'again: loop {
            let mut history = self.clone();
            let mut refused: Vec<&JournaledIdentity> = Vec::new();
            for (index, entry) in read.iter().enumerate() {
                let changed = history.take(entry, &objections.contested);
                if changed {
                    history.retry(&mut refused, &objections.contested);
                } else if record_in(entry).is_some_and(|record| !history.has(record)) {
                    refused.push(entry);
                }
                if let Some(since) = objections.look(index, changed, &history.set)?
                    && since < entry.position
                {
                    continue 'again;
                }
            }
            return Ok((history, refused.into_iter().filter_map(record_in).collect()));
        }
    }

    /// Try `refused` again as long as one of them counts, and keep the others in it.
    fn retry(&mut self, refused: &mut Vec<&JournaledIdentity>, contested: &ContestedDevices) {
        let mut changed = true;
        while changed {
            changed = false;
            refused.retain(|entry| {
                changed |= self.take(entry, contested);
                record_in(entry).is_some_and(|record| !self.has(record))
            });
        }
    }

    /// This history, which is what the journal says as far as it was read, with what was told and the
    /// entries `ahead`, which begin at the index `from` of the journal. Returns what was told and does
    /// not count beside it. A recovery beyond what was read waits, unless its device is `known`: what
    /// is missing before it may name another code, or have used this one up.
    fn go_on(
        &self,
        ahead: &[JournaledIdentity],
        from: usize,
        known: &BTreeSet<DeviceId>,
        told: Vec<Told>,
        objections: &mut Objections<'_>,
    ) -> Result<(Self, Vec<Told>)> {
        let waits = |entry: &JournaledIdentity| {
            matches!(
                record_in(entry),
                Some(IdentityRecord::Recovery { certificate: Some(certificate), .. })
                    if !known.contains(&certificate.statement.device)
            )
        };
        'again: loop {
            let mut history = self.clone();
            let mut left = told.clone();
            loop {
                let mut changed = history.take_told(&mut left, &objections.contested);
                for (index, entry) in (from..).zip(ahead) {
                    let took = !waits(entry) && history.take(entry, &objections.contested);
                    changed |= took;
                    if objections.look(index, took, &history.set)?.is_some() {
                        continue 'again;
                    }
                }
                if !changed {
                    return Ok((history, left));
                }
            }
        }
    }

    /// Take on what of `told` checks behind all this, and leave the rest in it. Whether any did.
    ///
    /// What a device signed comes before its next key and before its removal, because it could not
    /// count after them. Where two of them wait for each other, the first one that checks goes first.
    fn take_told(&mut self, told: &mut Vec<Told>, contested: &ContestedDevices) -> bool {
        let mut any = false;
        let mut waiting = true;
        loop {
            let mut took = false;
            let mut index = 0;
            while let Some(next) = told.get(index) {
                if has(&self.facts, &next.change) {
                    told.remove(index);
                } else if !(waiting && self.keeps_out(told, index))
                    && !contested.void(&next.change, u64::MAX, &self.set)
                    && self.change(&next.change, next.follows.as_ref())
                {
                    told.remove(index);
                    took = true;
                    if !waiting {
                        break;
                    }
                } else {
                    index += 1;
                }
            }
            any |= took;
            if !took && !waiting {
                return any;
            }
            waiting = took;
        }
    }

    /// Whether the change at `index` of `told` would keep out another one that is left there.
    fn keeps_out(&self, told: &[Told], index: usize) -> bool {
        let mut others = told.iter().enumerate();
        match &told[index].change {
            DeviceSetChange::KeyRotated { rotation, .. } => others.any(|(at, other)| {
                at != index && other.change.decided_with() == Some(&rotation.old_key)
            }),
            DeviceSetChange::Removed { removal, .. } => {
                let device = removal.statement.device;
                let keys: Vec<_> = self.facts.keys_of(device).collect();
                others.any(|(at, other)| match &other.change {
                    DeviceSetChange::KeyRotated { rotation, .. } => rotation.device == device,
                    change => {
                        at != index
                            && change
                                .decided_with()
                                .is_some_and(|signer| keys.contains(&signer))
                    }
                })
            }
            _ => false,
        }
    }

    fn has(&self, record: &IdentityRecord) -> bool {
        match record {
            IdentityRecord::DeviceSet(change) => has(&self.facts, change),
            IdentityRecord::Settlement(settlement) => {
                let mut removals = self.facts.removals.iter();
                removals.any(|held| held.removal == settlement.removal)
            }
            IdentityRecord::Recovery {
                certificate: Some(certificate),
                ..
            } => {
                let mut chain = self.facts.chain.iter();
                chain.any(|held| held.certificate == *certificate)
            }
            _ => true,
        }
    }

    /// Whether the journal's `entry` counts behind all this, and is behind it now.
    fn take(&mut self, entry: &JournaledIdentity, contested: &ContestedDevices) -> bool {
        let Some(record) = record_in(entry).filter(|record| !self.has(record)) else {
            return false;
        };
        match record {
            IdentityRecord::DeviceSet(change) => {
                // Whom the recovery code admitted comes in with its announcement alone (§4.6).
                let recovered = matches!(
                    change,
                    DeviceSetChange::Admitted { certificate, .. }
                        if matches!(certificate.statement.admitted_by, Admitter::RecoverySigner(_))
                );
                !recovered
                    && !contested.void(change, entry.position, &self.set)
                    && self.change(change, None)
            }
            // Each half alone would be an ordinary change: only both signatures together count.
            IdentityRecord::Settlement(settlement) => {
                let checks = (self.set.recovery_key())
                    .is_some_and(|code| settlement.check(&self.set, &code).is_ok());
                if checks {
                    for change in settlement.changes() {
                        self.change(&change, None);
                    }
                }
                checks
            }
            IdentityRecord::Recovery { .. } => self.recover(record).is_ok(),
            _ => false,
        }
    }

    /// Let in the device that the recovery `record` brings, and put the next code in force with it.
    /// Where either does not check, neither counts, and the reason is returned: `None` where the
    /// principal has no code.
    fn recover(&mut self, record: &IdentityRecord) -> std::result::Result<(), Option<String>> {
        let because = |why: &str| Some(why.to_owned());
        let (certificate, code) = crate::identity_recovery::announced_device(record)
            .ok_or_else(|| because("what it announces does not fit together"))?;
        if self.set.device(certificate.statement.device).is_some() {
            return Err(because("the identity has that device already"));
        }
        let signer = self.set.recovery_key().ok_or(None)?;
        if self.contradicted {
            return Err(because(
                "its journal names another first recovery code than this device was told",
            ));
        }
        let mut tried = self.clone();
        let admitted = DeviceSetChange::Admitted {
            certificate: certificate.clone(),
            signer,
        };
        let next = DeviceSetChange::RecoveryRotated {
            rotation: code.rotation.clone(),
            device_signature: code.device_signature,
            signer: certificate.statement.device_key,
        };
        if !tried.change(&admitted, None) || !tried.change(&next, None) {
            return Err(because(
                "it does not check against the recovery code in force",
            ));
        }
        *self = tried;
        Ok(())
    }

    /// Why the recovery `record` counts for nothing behind all this, if it is one.
    fn ignores(&self, ctx: &Ctx<'_>, record: &IdentityRecord) -> Result<Option<Ignored>> {
        let Err(why) = self.clone().recover(record) else {
            return Ok(None);
        };
        let why = match why {
            Some(why) => why,
            None => crate::first_code::why_none(ctx, &self.facts)?.to_owned(),
        };
        Ok(Ignored::of(record, why))
    }

    /// Whether `change` checks behind all this, and is behind it now. A new key goes behind the
    /// certificate it `follows` where that changes nothing else.
    fn change(
        &mut self,
        change: &DeviceSetChange,
        follows: Option<&Signed<DeviceCertificate>>,
    ) -> bool {
        let after_certificates = self.facts.chain.len();
        let taken = match change {
            DeviceSetChange::Admitted {
                certificate,
                signer,
            } => {
                let recovered = matches!(
                    certificate.statement.admitted_by,
                    Admitter::RecoverySigner(_)
                );
                let checks = !(recovered && self.contradicted)
                    && (self.set)
                        .admit_certificate(certificate.clone(), signer, self.now)
                        .is_ok();
                if checks {
                    self.facts.chain.push(ChainEntry {
                        certificate: certificate.clone(),
                        signer: *signer,
                    });
                }
                checks
            }
            DeviceSetChange::Removed { removal, signer } => {
                let checks = self.set.remove(removal.clone(), signer).is_ok();
                if checks {
                    self.facts.removals.push(DeviceRemoval {
                        after_certificates,
                        removal: removal.clone(),
                        signer: *signer,
                    });
                }
                checks
            }
            DeviceSetChange::RecoveryRotated {
                rotation,
                device_signature,
                signer,
            } => {
                let at = rotation.statement.rotated_at;
                let checks = self.facts.code_may_change_at(after_certificates, at)
                    && (self.set)
                        .rotate_recovery_key(rotation.clone(), *device_signature, signer)
                        .is_ok();
                if checks {
                    self.facts.recovery_changes.push(RecoveryChange {
                        after_certificates,
                        signer: *signer,
                        rotation: rotation.clone(),
                        device_signature: *device_signature,
                    });
                }
                checks
            }
            DeviceSetChange::KeyRotated { rotation, .. } => {
                let place = follows.and_then(|follows| self.place(rotation, follows));
                self.facts.rotations.push(KeyRotationRecord {
                    after_certificates: place.unwrap_or(after_certificates),
                    rotation: rotation.clone(),
                });
                let there =
                    (self.set.device(rotation.device)).is_some_and(|device| device.is_active());
                let checks = if there {
                    self.set.apply_device_key_rotation(rotation.clone()).is_ok()
                } else {
                    let of_removed = &mut self.of_removed;
                    check_of_removed(&self.facts, &self.set, of_removed, rotation).is_ok()
                };
                if !checks {
                    self.facts.rotations.pop();
                }
                checks
            }
            DeviceSetChange::RecoveryBound { .. } => false,
        };
        taken
    }

    /// The number of certificates before the new key that `rotation` gives its device, where that key
    /// goes behind the certificate it `follows`: `None` where the device or an earlier key of it came
    /// later, or where it signed something later with the key before.
    fn place(
        &self,
        rotation: &rtk_identity::DeviceKeyRotation,
        follows: &Signed<DeviceCertificate>,
    ) -> Option<usize> {
        let facts = &self.facts;
        let place = 1 + (facts.chain.iter()).position(|entry| entry.certificate == *follows)?;
        let mut there = facts.chain[..place].iter();
        let mut keys = facts.rotations.iter();
        let signed_later = (facts.chain[place..].iter())
            .map(|entry| entry.signer)
            .chain(
                (facts.removals.iter())
                    .filter(|held| held.after_certificates > place)
                    .map(|held| held.signer),
            )
            .chain(
                (facts.recovery_changes.iter())
                    .filter(|held| held.after_certificates > place)
                    .map(|held| held.signer),
            )
            .any(|signer| signer == rotation.old_key);
        (there.any(|entry| device_of(entry) == rotation.device)
            && !keys.any(|held| {
                held.rotation.device == rotation.device && held.after_certificates > place
            })
            && !signed_later)
            .then_some(place)
    }
}

/// Which recoveries somebody objected to, as far as a journal was gone through (§4.6).
struct Objections<'a> {
    principal: PrincipalId,
    root: Option<rtk_identity::OrgRoot>,
    /// The entries with a say about the devices.
    journal: &'a [JournaledIdentity],
    /// The index from which on both a recovery and an objection stand in it, if they do.
    both: Option<usize>,
    contested: ContestedDevices,
}

impl<'a> Objections<'a> {
    fn of(ctx: &Ctx<'_>, held: &PrincipalFacts, journal: &'a [JournaledIdentity]) -> Result<Self> {
        let first = |wanted: fn(&IdentityRecord) -> bool| {
            (journal.iter()).position(|entry| record_in(entry).is_some_and(wanted))
        };
        let recovered = first(|record| matches!(record, IdentityRecord::Recovery { .. }));
        let root = crate::trust::root(ctx, held.credential.statement.org);
        Ok(Self {
            principal: held.principal(),
            root: crate::receive::verdict(root)?.ok(),
            journal,
            both: recovered.zip(first(objects)).map(|(a, b)| a.max(b)),
            contested: ContestedDevices::default(),
        })
    }

    /// Look at the objections up to `index` of the journal, where `set` holds the devices that count
    /// there and `changed` says whether the entry there changed them. Returns the earliest position of
    /// one that was not known before.
    fn look(&mut self, index: usize, changed: bool, set: &DeviceSet) -> Result<Option<u64>> {
        let last = &self.journal[index];
        if self.both.is_none_or(|both| index < both)
            || !(changed || record_in(last).is_some_and(objects))
        {
            return Ok(None);
        }
        let journal = &self.journal[..=index];
        let sequenced = journal.iter().map(|entry| entry.sequenced_at);
        let contested = ContestedDevices::of_journal(
            journal,
            self.principal,
            set,
            self.root.as_ref(),
            rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
            sequenced.fold(last.sequenced_at, Timestamp::max),
        )
        .map_err(SdkError::from)?;
        Ok(self.contested.merge(contested))
    }
}
