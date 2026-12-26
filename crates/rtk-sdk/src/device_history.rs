//! The devices, keys and recovery code that an endpoint holds of a principal, derived from the
//! principal's identity journal (PRD §4.3, §4.6, §7.6).
//!
//! Members read the same journal, in pages that end at different places, and each of them also hears of
//! changes before the journal has them, or of later entries first. So what is held is never the result
//! of what came when. It is derived again whenever something was added:
//!
//! 1. The entries that were read, in their order, from the principal's first device on. An entry that
//!    does not check is tried again once a later one brought what it waits for ([`Awaits`]), in the order
//!    they have in the journal. What a device that came through a contested recovery signs after the
//!    objection counts for nothing. Everybody who read as far has this alike.
//! 2. Behind that, as if the journal had it next, what this endpoint was told and no entry says: by a
//!    card, by a space, or by this device itself. It counts as long as it checks there. It never makes
//!    an entry count that the journal alone refuses. With it come the entries heard of ahead of what
//!    was read.
//!
//! What was told is no record of its own: it is what is held and stands in no entry. What does not fit
//! any more is dropped, and counts once the journal has it.
//!
//! Anybody can fill the journal of their own identity, and everybody they talk to derives it, all of it
//! whenever it has more. So the steps this takes grow with the entries and not faster, and there is a
//! limit to what counts ([`PrincipalFacts::has_room`]).

use std::collections::{BTreeSet, HashMap, HashSet};

use rtk_crypto::VerifyingKey;
use rtk_identity::{
    ContestedDevices, DeviceSet, DeviceSetChange, IdentityEvent, IdentityRecord, JournalIndex,
    JournaledIdentity, Objections, RecoverySettlement,
};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_types::{DeviceId, Outcome, PrincipalId, Timestamp};

use crate::device_changes::{ByCertificate, KeysOfRemoved, check_of_removed};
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
    let here = Known::of(&held);
    let new: Vec<_> = (said.into_iter())
        .filter(|told| !here.has(&held, &told.change))
        .collect();
    if !new.is_empty() {
        card.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    }
    let shown = Known::of(&card);
    let less = known.iter().any(|told| !shown.has(&card, &told.change));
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
    let here = Known::of(&held);
    if (less || !new.is_empty()) && !new.iter().any(|told| here.has(&held, &told.change)) {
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
    let index = JournalIndex::of(&journal);
    let window = rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW;
    let start = History {
        known: Known::of(&start),
        facts: start,
        set,
        of_removed: KeysOfRemoved::new(),
        now: ctx.now,
        contradicted: first.contradicted,
        index: &index,
        objections: Objections::of(&index, principal, window),
        counted: Vec::new(),
        came: Vec::new(),
    };

    let read = journal.partition_point(|entry| entry.position <= through);
    let mut contested = ContestedDevices::default();
    let journaled = start.follow(&journal[..read], &mut contested)?;
    for record in journal[..read].iter().filter_map(record_in) {
        if matches!(record, IdentityRecord::Recovery { .. })
            && !journaled.has(record)
            && let Some(ignored) = journaled.ignores(ctx, record)?
        {
            ignored.say(ctx)?;
        }
    }

    let mut beside: Vec<Told> = Vec::new();
    let mut there: HashMap<_, Vec<usize>> = HashMap::new();
    for told in told_in(&held).into_iter().chain(told) {
        let signature = told.change.signature();
        let mut entries = index.signed(&signature).filter_map(record_in);
        let same = there.entry(signature.to_bytes()).or_default();
        if !same.iter().any(|at| beside[*at] == told)
            && !entries.any(|record| says(record, &told.change))
        {
            same.push(beside.len());
            beside.push(told);
        }
    }
    // Whoever is held already goes on counting while the journal is read up to its recovery: it may be
    // this device.
    let known: BTreeSet<_> = held.chain.iter().map(device_of).collect();
    let (whole, left) = journaled.go_on(&journal, read, &known, beside, &mut contested)?;
    tracing::debug!(target: "rtk_sdk::device_history", %principal, entries = journal.len(), steps = index.steps(), "derived the devices of an identity");
    // A device of the principal itself hears of what it journals before it reads that.
    for entry in journal[read..].iter().filter(|_| !own) {
        if let Some(record) = record_in(entry).filter(|record| !whole.has(record))
            && let Some(waits) = Ignored::unread(record)
        {
            waits.say(ctx)?;
        }
    }
    if left > 0 {
        tracing::info!(target: "rtk_sdk", %principal, changes = left, "something told of an identity does not fit its journal and does not count");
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
    let changes = ByCertificate::of(facts);
    let mut told = Vec::new();
    let mut tell = |change, follows| told.push(Told { change, follows });
    for (index, entry) in facts.chain.iter().enumerate() {
        if index > 0 {
            let change = DeviceSetChange::Admitted {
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
        for held in &after.removals {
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
    Known::of(facts).has(facts, change)
}

/// Where the lists of a principal's facts have each change.
#[derive(Clone, Default)]
struct Known {
    /// The place of each device in the chain.
    devices: HashMap<DeviceId, usize>,
    removed: HashSet<DeviceId>,
    /// The place of each new key of a device. It never has the same one twice.
    keys: HashMap<(DeviceId, VerifyingKey), usize>,
    /// The place of each next recovery code. None is in force twice.
    codes: HashMap<VerifyingKey, usize>,
}

impl Known {
    fn of(facts: &PrincipalFacts) -> Self {
        let mut known = Self::default();
        known.go_on(facts);
        known
    }

    /// Take in what came to `facts` at the end of its lists.
    fn go_on(&mut self, facts: &PrincipalFacts) {
        for (place, entry) in facts.chain.iter().enumerate().skip(self.devices.len()) {
            self.devices.insert(device_of(entry), place);
        }
        for held in facts.removals.iter().skip(self.removed.len()) {
            self.removed.insert(held.removal.statement.device);
        }
        for (place, held) in facts.rotations.iter().enumerate().skip(self.keys.len()) {
            let key = (held.rotation.device, held.rotation.new_key);
            self.keys.insert(key, place);
        }
        let codes = facts.recovery_changes.iter().enumerate();
        for (place, held) in codes.skip(self.codes.len()) {
            self.codes.insert(held.rotation.statement.new_key, place);
        }
    }

    /// Whether `facts`, whose places these are, have what `change` changes, by it or by another change.
    fn has(&self, facts: &PrincipalFacts, change: &DeviceSetChange) -> bool {
        match change {
            DeviceSetChange::Admitted { certificate, .. } => {
                let place = self.devices.get(&certificate.statement.device);
                place.is_some_and(|place| facts.chain[*place].certificate == *certificate)
            }
            DeviceSetChange::Removed { removal, .. } => {
                self.removed.contains(&removal.statement.device)
            }
            DeviceSetChange::KeyRotated { rotation, .. } => {
                let place = self.keys.get(&(rotation.device, rotation.new_key));
                place.is_some_and(|place| facts.rotations[*place].rotation == *rotation)
            }
            DeviceSetChange::RecoveryRotated { rotation, .. } => {
                let place = self.codes.get(&rotation.statement.new_key);
                place.is_some_and(|place| facts.recovery_changes[*place].rotation == *rotation)
            }
            // Settled before anything else (`crate::first_code`).
            DeviceSetChange::RecoveryBound { .. } => true,
        }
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

/// What has to come before a change that does not check yet can count.
///
/// A change is tried again only then. Whoever fills a journal with changes that never count would
/// otherwise have every one of them tried after each that does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Awaits {
    /// Another device has this as its current key, or a removed one as its last.
    Key(VerifyingKey),
    /// This device is there.
    Device(DeviceId),
    /// Any other device is there: a change of the recovery code has to be dated after what follows the
    /// same certificate.
    Certificate,
    /// Another recovery code is in force. Nothing says which one a change of the code was signed with.
    Code,
    /// This recovery code is in force.
    ThisCode(VerifyingKey),
}

/// What became of a change that was tried.
enum Tried {
    /// It counts now.
    Counts,
    Awaits(Awaits),
    /// Nothing that can still come makes it count.
    Never,
}

/// After how many changes of the recovery code one that was signed with an unknown code is given up. In
/// the journal of an honest person none stands before even one that it builds on.
const CODES_AWAITED: u8 = 16;

/// The entries of a journal that did not count when they were tried, by their index in it.
#[derive(Default)]
struct Waiting {
    by: HashMap<Awaits, Vec<usize>>,
    ready: BTreeSet<usize>,
    codes: HashMap<usize, u8>,
}

impl Waiting {
    fn put(&mut self, index: usize, awaits: Awaits) {
        if awaits == Awaits::Code {
            let codes = self.codes.entry(index).or_default();
            *codes += 1;
            if *codes > CODES_AWAITED {
                return;
            }
        }
        self.by.entry(awaits).or_default().push(index);
    }

    fn wake(&mut self, came: impl IntoIterator<Item = Awaits>) {
        for came in came {
            self.ready
                .extend(self.by.remove(&came).into_iter().flatten());
        }
    }

    /// Take the next entry to try again behind the one at `last`.
    fn next(&mut self, last: Option<usize>) -> Option<usize> {
        let behind = last.map_or(0, |last| last + 1);
        let next = self.ready.range(behind..).next().copied()?;
        self.ready.take(&next)
    }
}

/// What was told and does not count yet, in its order.
#[derive(Clone)]
struct Left {
    told: Vec<Option<Told>>,
    /// How many of them each key decided, and how many new keys there are of each device.
    signers: HashMap<VerifyingKey, usize>,
    keys: HashMap<DeviceId, usize>,
}

impl Left {
    fn of(told: Vec<Told>) -> Self {
        let mut left = Self {
            told: Vec::new(),
            signers: HashMap::new(),
            keys: HashMap::new(),
        };
        for told in &told {
            if let Some(signer) = told.change.decided_with() {
                *left.signers.entry(*signer).or_default() += 1;
            }
            if let DeviceSetChange::KeyRotated { rotation, .. } = &told.change {
                *left.keys.entry(rotation.device).or_default() += 1;
            }
        }
        left.told = told.into_iter().map(Some).collect();
        left
    }

    fn remove(&mut self, index: usize) {
        let Some(told) = self.told[index].take() else {
            return;
        };
        let signer = told.change.decided_with();
        if let Some(left) = signer.and_then(|signer| self.signers.get_mut(signer)) {
            *left -= 1;
        }
        if let DeviceSetChange::KeyRotated { rotation, .. } = &told.change
            && let Some(left) = self.keys.get_mut(&rotation.device)
        {
            *left -= 1;
        }
    }

    /// Whether `change`, which is one of them, would keep out another one behind `set`.
    fn keeps_out(&self, change: &DeviceSetChange, set: &DeviceSet) -> bool {
        let signed = |key: &VerifyingKey| self.signers.get(key).copied().unwrap_or(0);
        match change {
            DeviceSetChange::KeyRotated { rotation, .. } => signed(&rotation.old_key) > 0,
            DeviceSetChange::Removed { removal, signer } => {
                let device = removal.statement.device;
                self.keys.get(&device).is_some_and(|keys| *keys > 0)
                    || (set.keys_of(device)).any(|key| signed(&key) > usize::from(key == *signer))
            }
            _ => false,
        }
    }
}

/// A principal's history and the device set it makes, taken further one change at a time.
#[derive(Clone)]
struct History<'a> {
    facts: PrincipalFacts,
    /// Where `facts` have what.
    known: Known,
    set: DeviceSet,
    of_removed: KeysOfRemoved,
    now: Timestamp,
    /// Whether the journal names another first recovery code than this endpoint was told. Then neither
    /// lets anybody in.
    contradicted: bool,
    index: &'a JournalIndex<'a>,
    objections: Objections<'a>,
    /// The key that decided each change that was taken on, and the position of that.
    counted: Vec<(u64, VerifyingKey)>,
    /// What came with the changes since anybody asked, for those that await it.
    came: Vec<Awaits>,
}

impl History<'_> {
    /// This history with every entry of `read` that counts. Whom an objection meets joins `contested`.
    fn follow(&self, read: &[JournaledIdentity], contested: &mut ContestedDevices) -> Result<Self> {
        // An objection can turn out to count only later, as where the entry that let its signer in
        // stands behind it. What was taken on without it in between counts for nothing then, so all of
        // it is taken again with the objection known.
        'again: loop {
            let mut history = self.clone();
            let mut waiting = Waiting::default();
            for (index, entry) in read.iter().enumerate() {
                let changed = history.tries(index, entry, &mut waiting, contested);
                while !waiting.ready.is_empty() {
                    let mut last = None;
                    while let Some(next) = waiting.next(last) {
                        history.tries(next, &read[next], &mut waiting, contested);
                        last = Some(next);
                    }
                }
                if history.met(index, changed, contested)? {
                    continue 'again;
                }
            }
            return Ok(history);
        }
    }

    /// Look at the objections up to the one at `index` of the journal, where `changed` says whether
    /// anything changed. Whether one that was not known voids what was taken on.
    fn met(
        &mut self,
        index: usize,
        changed: bool,
        contested: &mut ContestedDevices,
    ) -> Result<bool> {
        let met = (self.objections).read(index, changed, &mut self.set, contested);
        let Some(since) = met.map_err(SdkError::from)? else {
            return Ok(false);
        };
        let mut counted = self.counted.iter();
        Ok(counted.any(|(position, signer)| {
            *position > since && contested.voids(signer, *position, &self.set)
        }))
    }

    /// Try the journal's `entry`, which has that index, behind all this. Whether it counts now. If not
    /// it goes to those that are `waiting`.
    fn tries(
        &mut self,
        index: usize,
        entry: &JournaledIdentity,
        waiting: &mut Waiting,
        contested: &ContestedDevices,
    ) -> bool {
        match self.take(entry, contested) {
            Tried::Counts => {
                waiting.wake(self.came.drain(..));
                true
            }
            Tried::Awaits(awaits) => {
                waiting.put(index, awaits);
                false
            }
            Tried::Never => false,
        }
    }

    /// This history, which is what `journal` says as far as it was read, with what was told and the
    /// entries that come from the index `from` on. Returns how much of what was told does not count
    /// beside it. A recovery beyond what was read waits, unless its device is `known`: what
    /// is missing before it may name another code, or have used this one up.
    fn go_on(
        &self,
        journal: &[JournaledIdentity],
        from: usize,
        known: &BTreeSet<DeviceId>,
        told: Vec<Told>,
        contested: &mut ContestedDevices,
    ) -> Result<(Self, usize)> {
        let waits = |entry: &JournaledIdentity| {
            matches!(
                record_in(entry),
                Some(IdentityRecord::Recovery { certificate: Some(certificate), .. })
                    if !known.contains(&certificate.statement.device)
            )
        };
        let ahead = &journal[from..];
        let objects = |entry| record_in(entry).is_some_and(objects);
        let last_objection = ahead.iter().rposition(objects).map(|index| from + index);
        let told = Left::of(told);
        'again: loop {
            let mut history = self.clone();
            // What was read stays as it is.
            history.counted.clear();
            history.came.clear();
            let mut left = told.clone();
            let mut waiting = Waiting::default();
            history.take_told(&mut left, contested);
            for (index, entry) in (from..).zip(ahead) {
                let took = !waits(entry) && history.tries(index, entry, &mut waiting, contested);
                if history.met(index, took, contested)? {
                    continue 'again;
                }
            }
            loop {
                let mut changed = history.take_told(&mut left, contested);
                waiting.wake(history.came.drain(..));
                let mut last = None;
                while let Some(next) = waiting.next(last) {
                    if history.tries(next, &journal[next], &mut waiting, contested) {
                        changed = true;
                        if history.met(next, true, contested)? {
                            continue 'again;
                        }
                    }
                    last = Some(next);
                }
                if changed
                    && let Some(objection) = last_objection
                    && history.met(objection, true, contested)?
                {
                    continue 'again;
                }
                if !changed && waiting.ready.is_empty() {
                    let left = left.told.iter().flatten().count();
                    return Ok((history, left));
                }
            }
        }
    }

    /// Take on what of `left` checks behind all this. Whether any did.
    ///
    /// What a device signed comes before its next key and before its removal, because it could not
    /// count after them. Where two of them wait for each other, the first one that checks goes first.
    fn take_told(&mut self, left: &mut Left, contested: &ContestedDevices) -> bool {
        let mut any = false;
        let mut waiting = true;
        loop {
            let mut took = false;
            for index in 0..left.told.len() {
                let Some(next) = &left.told[index] else {
                    continue;
                };
                self.index.step();
                if self.known.has(&self.facts, &next.change) {
                    left.remove(index);
                } else if !(waiting && left.keeps_out(&next.change, &self.set))
                    && !contested.void(&next.change, u64::MAX, &self.set)
                    && matches!(
                        self.change(&next.change, next.follows.as_ref()),
                        Tried::Counts
                    )
                {
                    self.count(&next.change, u64::MAX);
                    left.remove(index);
                    took = true;
                    if !waiting {
                        break;
                    }
                }
            }
            left.told.retain(Option::is_some);
            any |= took;
            if !took && !waiting {
                return any;
            }
            waiting = took;
        }
    }

    fn count(&mut self, change: &DeviceSetChange, position: u64) {
        let signer = change.decided_with();
        self.counted
            .extend(signer.map(|signer| (position, *signer)));
    }

    fn has(&self, record: &IdentityRecord) -> bool {
        match record {
            IdentityRecord::DeviceSet(change) => self.known.has(&self.facts, change),
            IdentityRecord::Settlement(settlement) => {
                let mut removals = self.facts.removals.iter();
                removals.any(|held| held.removal == settlement.removal)
            }
            IdentityRecord::Recovery {
                certificate: Some(certificate),
                ..
            } => {
                let place = self.known.devices.get(&certificate.statement.device);
                place.is_some_and(|place| self.facts.chain[*place].certificate == *certificate)
            }
            _ => true,
        }
    }

    /// Try whether the journal's `entry` counts behind all this.
    fn take(&mut self, entry: &JournaledIdentity, contested: &ContestedDevices) -> Tried {
        self.index.step();
        match record_in(entry) {
            Some(IdentityRecord::DeviceSet(change)) => {
                // Whom the recovery code admitted comes in with its announcement alone (§4.6).
                let recovered = matches!(
                    change,
                    DeviceSetChange::Admitted { certificate, .. }
                        if matches!(certificate.statement.admitted_by, Admitter::RecoverySigner(_))
                );
                if recovered || contested.void(change, entry.position, &self.set) {
                    return Tried::Never;
                }
                let tried = self.change(change, None);
                if matches!(tried, Tried::Counts) {
                    self.count(change, entry.position);
                }
                tried
            }
            Some(IdentityRecord::Settlement(settlement)) => self.settle(settlement),
            Some(record @ IdentityRecord::Recovery { .. }) => self.recover(record),
            _ => Tried::Never,
        }
    }

    /// Try whether `settlement` counts behind all this. Each half alone would be an ordinary change:
    /// only both signatures together count. Then each half counts as far as it can, and where neither
    /// changes anything the settlement did not count either.
    fn settle(&mut self, settlement: &RecoverySettlement) -> Tried {
        // Nobody who came in through a recovery settles anything.
        let by = self.set.active_with(&settlement.signer);
        if by.is_none_or(|by| self.set.recovered_through(by).is_some()) {
            return Tried::Awaits(Awaits::Key(settlement.signer));
        }
        let Some(code) = self.set.recovery_key() else {
            return Tried::Never;
        };
        if self.known.removed.contains(&settlement.removed()) {
            let mut removals = self.facts.removals.iter();
            if removals.any(|held| held.removal == settlement.removal) {
                return Tried::Never;
            }
        }
        if settlement.check(&self.set, &code).is_err() {
            return Tried::Awaits(Awaits::Code);
        }
        let mut awaits = None;
        let mut counts = false;
        for change in settlement.changes() {
            match self.change(&change, None) {
                Tried::Counts => counts = true,
                Tried::Awaits(other) => awaits = awaits.or(Some(other)),
                Tried::Never => {}
            }
        }
        match awaits {
            _ if counts => Tried::Counts,
            Some(awaits) => Tried::Awaits(awaits),
            None => Tried::Never,
        }
    }

    /// Let in the device that the recovery `record` brings, and put the next code in force with it.
    /// Where either does not check, neither counts.
    fn recover(&mut self, record: &IdentityRecord) -> Tried {
        let changes = match self.recovery(record) {
            Ok(changes) => changes,
            Err(why) => return why.0,
        };
        let before = self.clone();
        for change in changes {
            if !matches!(self.change(&change, None), Tried::Counts) {
                *self = before;
                return Tried::Never;
            }
        }
        Tried::Counts
    }

    /// What the recovery `record` changes behind all this, or why it counts for nothing here: `None`
    /// where the principal has no code.
    fn recovery(
        &self,
        record: &IdentityRecord,
    ) -> std::result::Result<[DeviceSetChange; 2], Box<(Tried, Option<String>)>> {
        let because = |tried, why: &str| Box::new((tried, Some(why.to_owned())));
        let never = |why| because(Tried::Never, why);
        let (certificate, code) = crate::identity_recovery::announced_device(record)
            .ok_or_else(|| never("what it announces does not fit together"))?;
        if self.set.device(certificate.statement.device).is_some() {
            return Err(never("the identity has that device already"));
        }
        let signer = (self.set.recovery_key()).ok_or_else(|| Box::new((Tried::Never, None)))?;
        if self.contradicted {
            return Err(never(
                "its journal names another first recovery code than this device was told",
            ));
        }
        let unfit = "it does not check against the recovery code in force";
        if code.signer != signer {
            let awaits = Tried::Awaits(Awaits::ThisCode(code.signer));
            return Err(because(awaits, unfit));
        }
        if !self.set.code_may_follow(&code.rotation.statement) {
            return Err(never(unfit));
        }
        let admitted = DeviceSetChange::Admitted {
            certificate: certificate.clone(),
            signer,
        };
        if !self.facts.has_room(&admitted) {
            return Err(never("the identity was recovered too often"));
        }
        let next = DeviceSetChange::RecoveryRotated {
            rotation: code.rotation.clone(),
            device_signature: code.device_signature,
            signer: certificate.statement.device_key,
        };
        Ok([admitted, next])
    }

    /// Why the recovery `record` counts for nothing behind all this, if it is one.
    fn ignores(&self, ctx: &Ctx<'_>, record: &IdentityRecord) -> Result<Option<Ignored>> {
        let why = match self.recovery(record) {
            Ok(_) => return Ok(None),
            Err(why) => match why.1 {
                Some(why) => why,
                None => crate::first_code::why_none(ctx, &self.facts)?.to_owned(),
            },
        };
        Ok(Ignored::of(record, why))
    }

    /// Try whether `change` checks behind all this. If it does it is behind it now. A new key goes
    /// behind the certificate it `follows` where that changes nothing else.
    fn change(
        &mut self,
        change: &DeviceSetChange,
        follows: Option<&Signed<DeviceCertificate>>,
    ) -> Tried {
        let tried = self.tried(change, follows);
        if matches!(tried, Tried::Counts) {
            self.known.go_on(&self.facts);
        }
        tried
    }

    fn tried(
        &mut self,
        change: &DeviceSetChange,
        follows: Option<&Signed<DeviceCertificate>>,
    ) -> Tried {
        // What is missing is asked first: a signature takes much longer to check.
        let after_certificates = self.facts.chain.len();
        if !self.facts.has_room(change) {
            return Tried::Never;
        }
        match change {
            DeviceSetChange::Admitted {
                certificate,
                signer,
            } => {
                let device = &certificate.statement;
                if self.set.device(device.device).is_some() {
                    return Tried::Never;
                }
                if let Admitter::Device(by) = device.admitted_by {
                    match self.set.device(by) {
                        None => return Tried::Awaits(Awaits::Device(by)),
                        Some(by) if !by.is_active() => return Tried::Never,
                        Some(by) if by.current_key() != *signer => {
                            return Tried::Awaits(Awaits::Key(*signer));
                        }
                        Some(_) => {}
                    }
                }
                let recovered = matches!(device.admitted_by, Admitter::RecoverySigner(_));
                if recovered && self.contradicted
                    || (self.set)
                        .admit_certificate(certificate.clone(), signer, self.now)
                        .is_err()
                {
                    return Tried::Never;
                }
                self.facts.chain.push(ChainEntry {
                    certificate: certificate.clone(),
                    signer: *signer,
                });
                self.came.extend([
                    Awaits::Device(device.device),
                    Awaits::Key(device.device_key),
                    Awaits::Certificate,
                ]);
            }
            DeviceSetChange::Removed { removal, signer } => {
                let device = removal.statement.device;
                let last = match self.set.device(device) {
                    None => return Tried::Awaits(Awaits::Device(device)),
                    Some(device) if !device.is_active() => return Tried::Never,
                    Some(device) => device.current_key(),
                };
                if self.set.active_with(signer).is_none() {
                    return Tried::Awaits(Awaits::Key(*signer));
                }
                if self.set.remove(removal.clone(), signer).is_err() {
                    return Tried::Never;
                }
                self.facts.removals.push(DeviceRemoval {
                    after_certificates,
                    removal: removal.clone(),
                    signer: *signer,
                });
                self.gave_up(last);
            }
            DeviceSetChange::RecoveryRotated {
                rotation,
                device_signature,
                signer,
            } => {
                let at = rotation.statement.rotated_at;
                if self.set.active_with(signer).is_none() {
                    return Tried::Awaits(Awaits::Key(*signer));
                }
                if self.set.recovery_key().is_none()
                    || !self.set.code_may_follow(&rotation.statement)
                {
                    return Tried::Never;
                }
                if !self.facts.code_may_change_at(after_certificates, at) {
                    return Tried::Awaits(Awaits::Certificate);
                }
                let changed =
                    (self.set).rotate_recovery_key(rotation.clone(), *device_signature, signer);
                if changed.is_err() {
                    return Tried::Awaits(Awaits::Code);
                }
                self.facts.recovery_changes.push(RecoveryChange {
                    after_certificates,
                    signer: *signer,
                    rotation: rotation.clone(),
                    device_signature: *device_signature,
                });
                let code = Awaits::ThisCode(rotation.statement.new_key);
                self.came.extend([Awaits::Code, code]);
            }
            DeviceSetChange::KeyRotated { rotation, .. } => {
                let Some(device) = self.set.device(rotation.device) else {
                    return Tried::Awaits(Awaits::Device(rotation.device));
                };
                let active = device.is_active();
                let last = (self.of_removed.get(&rotation.device))
                    .map_or(device.current_key(), |keys| keys.last);
                if last != rotation.old_key {
                    return Tried::Awaits(Awaits::Key(rotation.old_key));
                }
                let place = follows.and_then(|follows| self.place(rotation, follows));
                let checks = if active {
                    self.set.apply_device_key_rotation(rotation.clone()).is_ok()
                } else {
                    check_of_removed(&self.set, &mut self.of_removed, rotation).is_ok()
                };
                if !checks {
                    return Tried::Never;
                }
                self.facts.rotations.push(KeyRotationRecord {
                    after_certificates: place.unwrap_or(after_certificates),
                    rotation: rotation.clone(),
                });
                self.came.push(Awaits::Key(rotation.new_key));
                self.gave_up(rotation.old_key);
            }
            DeviceSetChange::RecoveryBound { .. } => return Tried::Never,
        }
        Tried::Counts
    }

    /// A device does not have `key` any more. Where another one does, that is who signs with it now.
    fn gave_up(&mut self, key: VerifyingKey) {
        if self.set.active_with(&key).is_some() {
            self.came.push(Awaits::Key(key));
        }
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
        let there = |device| self.known.devices.get(&device).copied();
        let place = 1 + there(follows.statement.device)
            .filter(|place| facts.chain[*place].certificate == *follows)?;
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
        (there(rotation.device).is_some_and(|device| device < place)
            && !keys.any(|held| {
                held.rotation.device == rotation.device && held.after_certificates > place
            })
            && !signed_later)
            .then_some(place)
    }
}
