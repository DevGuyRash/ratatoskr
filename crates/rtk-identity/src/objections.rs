//! Which recoveries somebody objected to, followed while a journal is gone through (§4.6).
//!
//! [`crate::replay_recoveries`] says how each recovery stands in a whole journal. Whoever derives a
//! principal's devices from the journal has to know after every entry whom an objection met, because
//! the entries after it depend on that. Going through all of the journal again for each of them would
//! let one person keep everybody busy, so [`Objections`] looks only at what an entry can have changed.
//! The rules are the same functions.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rtk_crypto::{Signature, VerifyingKey};
use rtk_proto::Admitter;
use rtk_types::{DeviceId, PrincipalId};

use crate::controller::{eligible_objection, objects_with};
use crate::core::{DeviceSet, DeviceSetEntryKind, JournalPoint, KeySince};
use crate::journal::{
    DeviceSetChange, IdentityEvent, IdentityRecord, JournaledIdentity, earliest_objection,
    recovery_by_code,
};
use crate::recovery::{RecoveryEvent, RecoveryEventKind};

/// Where a journal holds each change of a device set first.
pub struct JournalIndex<'a> {
    entries: Vec<&'a JournaledIdentity>,
    /// The entries that have a change with this signature. Anybody can put a signature beside
    /// another statement, so the change itself is compared too.
    signed: HashMap<[u8; 64], Vec<usize>>,
    steps: Cell<usize>,
}

impl<'a> JournalIndex<'a> {
    /// The index of `entries`, which are in journal order.
    pub fn of(entries: impl IntoIterator<Item = &'a JournaledIdentity>) -> Self {
        let entries: Vec<_> = entries.into_iter().collect();
        let mut signed: HashMap<_, Vec<usize>> = HashMap::new();
        for (index, entry) in entries.iter().enumerate() {
            for signature in signatures(entry) {
                signed.entry(signature).or_default().push(index);
            }
        }
        Self {
            steps: Cell::new(entries.len()),
            entries,
            signed,
        }
    }

    /// The entries that have a change with `signature`, in order.
    pub fn signed(&self, signature: &Signature) -> impl Iterator<Item = &'a JournaledIdentity> {
        let entries = self.signed.get(&signature.to_bytes());
        let entries = entries.into_iter().flatten();
        entries.map(|index| self.entries[*index])
    }

    /// Indexed entries and replay visits. This does not measure time spent
    /// verifying signatures or the cost of a map lookup.
    pub fn steps(&self) -> usize {
        self.steps.get()
    }

    /// Count one of them.
    pub fn step(&self) {
        self.steps.set(self.steps.get() + 1);
    }

    /// The entries that have the chain entry `kind`, in order.
    fn holding(&self, kind: &DeviceSetEntryKind) -> impl Iterator<Item = usize> {
        let signature = match kind {
            DeviceSetEntryKind::Certificate(held) => Some(held.signature),
            DeviceSetEntryKind::Removal(held) => Some(held.signature),
            DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } => Some(recovery.signature),
            DeviceSetEntryKind::DeviceKeyRotation(held) => Some(held.old_signature),
            // No entry brings one.
            DeviceSetEntryKind::RecoveryRemoval(_) => None,
        };
        let entries = signature.and_then(|signature| self.signed.get(&signature.to_bytes()));
        let entries = entries.into_iter().flatten().copied();
        entries.filter(|index| journals(self.entries[*index], kind))
    }

    /// The first entry that has the chain entry `kind`.
    fn first(&self, kind: &DeviceSetEntryKind) -> Option<usize> {
        self.holding(kind).next()
    }

    /// Where each removal and each change of the recovery code in `device_set` counts, by its place in
    /// the chain: where the last of what it names comes, as [`crate::history::History`] takes it on.
    /// One that no entry has is left out.
    pub(crate) fn counted(&self, device_set: &DeviceSet) -> BTreeMap<u64, Counted> {
        let mut counted = BTreeMap::new();
        // Since when each device has its current key.
        let mut keyed: HashMap<DeviceId, u64> = HashMap::new();
        // The code in force, since when each was, and the one before each.
        let mut code = device_set.first_code();
        let mut coded: HashMap<VerifyingKey, u64> = HashMap::new();
        let mut before: HashMap<VerifyingKey, VerifyingKey> = HashMap::new();
        for entry in device_set.entries() {
            let signer = match entry.admitted_by {
                Admitter::Device(by) => keyed.get(&by).copied().unwrap_or(0),
                _ => 0,
            };
            let place = |since: u64| {
                let first = self.first(&entry.kind)?;
                Some(self.entries[first].position.max(since))
            };
            if let DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } = &entry.kind {
                let next = recovery.statement.new_key;
                before.extend(code.replace(next).map(|code| (next, code)));
            }
            // The code with which the entry at `index` settled, if that is a settlement. Somebody may
            // have put one together that does not check.
            let settled = |index: usize| match &self.entries[index].event {
                IdentityEvent::Record(IdentityRecord::Settlement(held)) => {
                    let rotation = &held.rotation.statement;
                    let used = before.get(&rotation.new_key).copied();
                    let used = rotation.old_key.or(used).or(code);
                    let checks = |used: &_| {
                        device_set.had_code(used)
                            && held.checks_with(entry.admitted_by, device_set, used)
                    };
                    Some(used.filter(checks))
                }
                _ => None,
            };
            // Since where the code that this needs is in force.
            let since = |code: Option<&VerifyingKey>| {
                code.and_then(|code| coded.get(code)).copied().unwrap_or(0)
            };
            let first = || {
                let mut holding = self.holding(&entry.kind);
                let checks = holding.find(|index| settled(*index) != Some(None));
                checks.or_else(|| self.first(&entry.kind))
            };
            match &entry.kind {
                DeviceSetEntryKind::Certificate(held) => {
                    let place = place(signer).unwrap_or(0);
                    keyed.insert(held.statement.device, place);
                }
                DeviceSetEntryKind::DeviceKeyRotation(held) => {
                    keyed.insert(held.device, place(signer).unwrap_or(0));
                }
                DeviceSetEntryKind::Removal(_) => {
                    // Only the signer and any settlement code need to be present.
                    if let Some(first) = first() {
                        let used = settled(first).flatten();
                        let position = self.entries[first].position.max(signer);
                        let position = position.max(since(used.as_ref()));
                        let settles = used.is_some();
                        counted.insert(entry.position, Counted { position, settles });
                    }
                }
                DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } => {
                    let next = recovery.statement.new_key;
                    if let Some(first) = first() {
                        let position = self.entries[first].position.max(signer);
                        let position = position.max(since(before.get(&next)));
                        let settles = settled(first).flatten().is_some();
                        counted.insert(entry.position, Counted { position, settles });
                        coded.insert(next, position);
                    }
                }
                DeviceSetEntryKind::RecoveryRemoval(_) => {}
            }
        }
        counted
    }

    /// `device_set` read against this journal: each change in force for what the journal holds after
    /// it, never from the time its signer put in it (§4.11), and one the journal does not hold in force
    /// at no point of it. An announcement, a veto or a revocation is thereby checked against the keys
    /// and members the set had at its own journal position, so a change journaled after it, whatever
    /// time it claims or shares with it, never decides it, and one journaled before it always does.
    ///
    /// A device and a key speak for themselves from where they stand. What takes a device away or
    /// changes the recovery code does so where it `counted`.
    pub(crate) fn sequenced(
        &self,
        device_set: &DeviceSet,
        counted: &BTreeMap<u64, Counted>,
    ) -> DeviceSet {
        let mut held = self.sequenced_devices(device_set, counted);
        held.role_vetoes.clear();
        for (index, entry) in self.entries.iter().enumerate() {
            self.role_objection(index, entry, &mut held);
        }
        held
    }

    pub(crate) fn sequenced_devices(
        &self,
        device_set: &DeviceSet,
        counted: &BTreeMap<u64, Counted>,
    ) -> DeviceSet {
        let entries = device_set.entries().iter();
        let sequenced = entries.filter_map(|entry| {
            let place = match counted.get(&entry.position) {
                Some(counted) => counted.position,
                None => self.entries[self.first(&entry.kind)?].position,
            };
            Some((entry.position, place))
        });
        device_set.sequenced_by(sequenced.collect())
    }

    fn role_objection(&self, index: usize, entry: &JournaledIdentity, set: &mut DeviceSet) {
        if let IdentityEvent::Record(IdentityRecord::RecoveryVeto(veto)) = &entry.event
            && let Some(role) = &veto.statement.role
            && role.mandate.action == crate::RecoveryAction::Object(veto.statement.change)
            && role.recorded(
                set,
                self.entries[..index].iter().copied(),
                entry.sequenced_at,
            )
            && crate::known::verify(veto, &role.mandate.delegate).is_ok()
        {
            set.role_vetoes
                .insert(entry.position, veto.signature.to_bytes());
        }
    }
}

/// Where a removal or a change of the recovery code counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Counted {
    pub(crate) position: u64,
    /// Whether a settlement brought it.
    pub(crate) settles: bool,
}

/// The signatures of the changes `entry` has.
fn signatures(entry: &JournaledIdentity) -> Vec<[u8; 64]> {
    let IdentityEvent::Record(record) = &entry.event else {
        return Vec::new();
    };
    let signatures = match record {
        IdentityRecord::DeviceSet(change) => vec![change.signature()],
        IdentityRecord::Settlement(settlement) => {
            vec![settlement.rotation.signature, settlement.removal.signature]
        }
        IdentityRecord::Recovery {
            certificate: Some(certificate),
            code: Some(code),
            ..
        } => vec![certificate.signature, code.rotation.signature],
        _ => Vec::new(),
    };
    signatures.iter().map(|held| held.to_bytes()).collect()
}

/// Whether `entry` has the chain entry `kind`.
fn journals(entry: &JournaledIdentity, kind: &DeviceSetEntryKind) -> bool {
    match &entry.event {
        IdentityEvent::Record(IdentityRecord::DeviceSet(change)) => change.journals(kind),
        IdentityEvent::Record(IdentityRecord::Settlement(settlement)) => {
            let mut changes = settlement.changes().into_iter();
            changes.any(|change| change.journals(kind))
        }
        // The announcement of a recovery admits its device and changes the code (§4.6).
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement,
            certificate: Some(certificate),
            code: Some(code),
            ..
        }) if !announcement
            .statement
            .proposed_at
            .is_ahead_of(entry.sequenced_at) =>
        {
            match kind {
                DeviceSetEntryKind::Certificate(held) => held == certificate,
                DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } => {
                    *recovery == code.rotation
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// The devices that a recovery brought and that somebody objected to, each with the position of the
/// first objection that counts. From there on neither such a device nor one it let in removes, links or
/// replaces anything (§4.6). What it changed before stands, and its own new key is no such change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContestedDevices(BTreeMap<DeviceId, u64>);

impl ContestedDevices {
    /// `device` is contested from `since` on. Whether that was not known, or only from later on.
    fn add(&mut self, device: DeviceId, since: u64) -> bool {
        let earlier = self.0.get(&device).is_none_or(|known| since < *known);
        if earlier {
            self.0.insert(device, since);
        }
        earlier
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `change` counts for nothing at `position` of the journal, where `device_set` holds the
    /// devices that count there.
    pub fn void(&self, change: &DeviceSetChange, position: u64, device_set: &DeviceSet) -> bool {
        change
            .decided_with()
            .is_some_and(|signer| self.voids(signer, position, device_set))
    }

    /// The same for a change that `signer` decided.
    pub fn voids(&self, signer: &VerifyingKey, position: u64, device_set: &DeviceSet) -> bool {
        device_set
            .device_with(signer)
            .and_then(|device| device_set.recovered_through(device))
            .and_then(|through| self.0.get(&through))
            .is_some_and(|since| *since < position)
    }
}

/// The announcements of the recovery of one device.
#[derive(Clone, Default)]
struct Announcements<'a> {
    /// In journal order.
    entries: Vec<&'a JournaledIdentity>,
    /// How many of them were found to count for nothing.
    refused: usize,
}

/// A recovery that counts, and who objected to it.
#[derive(Clone)]
struct Recovery {
    event: RecoveryEvent,
    digest: [u8; 32],
    at: JournalPoint,
    /// The keys that somebody can object with, but for those of the devices in `stale`, about which the
    /// chain says more since.
    keys: Vec<KeySince>,
    stale: BTreeSet<DeviceId>,
    /// How many of the objections that name it were checked.
    checked: usize,
    /// The first one that counts, by its place among them, and its position.
    met: Option<(usize, JournalPoint)>,
}

/// What came into the chain behind an objection that the journal has after it.
#[derive(Default)]
struct Late {
    /// Whether anything about a device did.
    devices: bool,
    /// The recovery signers that did, in their order, each with the position from which on it was in
    /// force.
    codes: Vec<(u64, VerifyingKey)>,
}

/// The recoveries of one principal and the objections to them, as far as a journal was gone through.
#[derive(Clone)]
pub struct Objections<'a> {
    index: &'a JournalIndex<'a>,
    owner: PrincipalId,
    windows: rtk_proto::ObjectionWindows,
    /// How many entries were read.
    read: usize,
    /// How many entries of the chain were looked up in the journal, and those that it has further on
    /// than it was read.
    placed: usize,
    ahead: BTreeMap<usize, Vec<u64>>,
    announced: BTreeMap<DeviceId, Announcements<'a>>,
    /// Only these devices need updates on each change. The others wait by ID.
    recoveries: BTreeMap<DeviceId, Recovery>,
    /// The devices with announcements that were not judged yet.
    unheard: BTreeSet<DeviceId>,
    /// The objections by what they name, in order.
    named: HashMap<[u8; 32], Vec<&'a JournaledIdentity>>,
    /// The position of the last one.
    last: Option<u64>,
}

impl<'a> Objections<'a> {
    /// Those of `owner` in the journal of `index`, of which nothing was read yet.
    pub fn of(
        index: &'a JournalIndex<'a>,
        owner: PrincipalId,
        windows: rtk_proto::ObjectionWindows,
    ) -> Self {
        Self {
            index,
            owner,
            windows,
            read: 0,
            placed: 0,
            ahead: BTreeMap::new(),
            announced: BTreeMap::new(),
            recoveries: BTreeMap::new(),
            unheard: BTreeSet::new(),
            named: HashMap::new(),
            last: None,
        }
    }

    /// Read on through the entry `index`, where `set` holds the devices that count there and `changed`
    /// says whether that entry changed them. Whom an objection met joins `contested`. Returns the
    /// earliest position of an objection that it did not know.
    ///
    /// `set` is the same one all the way. It is read against the journal from here on.
    pub fn read(
        &mut self,
        index: usize,
        changed: bool,
        set: &mut DeviceSet,
        contested: &mut ContestedDevices,
    ) -> Option<u64> {
        for offset in self.read..=index {
            self.index
                .role_objection(offset, self.index.entries[offset], set);
        }
        for entry in &self.index.entries[self.read.min(index + 1)..=index] {
            self.note(entry);
        }
        self.read = self.read.max(index + 1);
        let objects = target(self.index.entries[index]).is_some();
        if self.announced.is_empty() || self.last.is_none() || !(changed || objects) {
            return None;
        }
        let late = self.place(index, set);
        let mut news = false;
        for recovery in self.recoveries.values_mut() {
            if let Some(named) = self.named.get(&recovery.digest) {
                news |= recovery.judge(named, &late, set, self.index);
            }
        }
        for device in self.announce(set) {
            news = true;
            if let Some(recovery) = self.recoveries.get_mut(&device)
                && let Some(named) = self.named.get(&recovery.digest)
            {
                recovery.judge(named, &Late::default(), set, self.index);
            }
        }
        news.then(|| self.gather(set, contested)).flatten()
    }

    fn note(&mut self, entry: &'a JournaledIdentity) {
        self.index.step();
        if let Some(target) = target(entry) {
            self.last = Some(entry.position);
            if entry.event.principal() == self.owner {
                self.named.entry(target).or_default().push(entry);
            }
        }
        if let IdentityEvent::Record(IdentityRecord::Recovery { announcement, .. }) = &entry.event {
            let statement = &announcement.statement;
            if statement.kind == RecoveryEventKind::RecoveredWithRecoveryKey
                && statement.principal == self.owner
                && let Some(device) = statement.device
            {
                let held = self.announced.entry(device).or_default();
                held.entries.push(entry);
                self.unheard.insert(device);
            }
        }
    }

    /// Give what is new in the chain of `set` its place in the journal, and note of which devices it
    /// says more.
    fn place(&mut self, index: usize, set: &mut DeviceSet) -> Late {
        let mut new: Vec<_> = (self.placed..set.entries().len()).collect();
        self.placed = set.entries().len();
        let further = self.ahead.split_off(&(index + 1));
        let there = std::mem::replace(&mut self.ahead, further);
        new.extend(there.into_values().flatten().map(|entry| entry as usize));
        let (mut places, mut late) = (Vec::new(), Late::default());
        for entry in new {
            self.index.step();
            let entry = &set.entries()[entry];
            let place = match self.index.first(&entry.kind) {
                _ if set.placed(entry.position).is_some() => set.placed(entry.position),
                Some(first) if first <= index => {
                    let place = self.index.entries[first].position;
                    places.push((entry.position, place));
                    Some(place)
                }
                Some(first) => {
                    self.ahead.entry(first).or_default().push(entry.position);
                    None
                }
                None => None,
            };
            let before = place.filter(|place| self.last.is_some_and(|last| *place < last));
            let device = match &entry.kind {
                DeviceSetEntryKind::Certificate(held) => {
                    // A device that the journal does not let in was there before all of it.
                    late.devices |= place.is_none();
                    held.statement.device
                }
                DeviceSetEntryKind::DeviceKeyRotation(held) => held.device,
                DeviceSetEntryKind::Removal(held) => held.statement.device,
                DeviceSetEntryKind::RecoveryRemoval(held) => held.statement.device,
                DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } => {
                    let code = recovery.statement.new_key;
                    late.codes.extend(before.map(|place| (place, code)));
                    continue;
                }
            };
            late.devices |= before.is_some();
            for recovery in self.recoveries.values_mut() {
                recovery.stale.insert(device);
            }
            // The key that a recovery has to be announced with may be another one now.
            if let Some(held) = self.announced.get_mut(&device) {
                held.refused = 0;
                self.unheard.insert(device);
            }
        }
        set.journaled(places);
        late
    }

    /// Judge the announcements that wait for it. Returns the devices whose recovery counts from now on.
    fn announce(&mut self, set: &DeviceSet) -> Vec<DeviceId> {
        let mut new = Vec::new();
        let unheard = std::mem::take(&mut self.unheard);
        for device in unheard {
            self.index.step();
            let Some(held) = self.announced.get_mut(&device) else {
                continue;
            };
            // place() puts this ID back when its certificate arrives.
            if set.device(device).is_none() || self.recoveries.contains_key(&device) {
                continue;
            }
            while let Some(entry) = held.entries.get(held.refused) {
                self.index.step();
                let event = recovery_by_code(entry, set, self.windows.at(entry.sequenced_at));
                match event.and_then(|event| Some((event.digest().ok()?, event))) {
                    Some((digest, event)) => {
                        self.recoveries.insert(
                            device,
                            Recovery {
                                event,
                                digest,
                                at: entry.point(),
                                keys: Vec::new(),
                                stale: set.ever().collect(),
                                checked: 0,
                                met: None,
                            },
                        );
                        new.push(device);
                        break;
                    }
                    None => held.refused += 1,
                }
            }
        }
        new
    }

    /// Everybody whose recovery met an objection, or who came of such a one, joins `contested`.
    fn gather(&self, set: &DeviceSet, contested: &mut ContestedDevices) -> Option<u64> {
        let met = |device| {
            let recovery = self.recoveries.get(&device)?;
            recovery.met.map(|(_, point)| point)
        };
        let mut new: Option<u64> = None;
        for device in self.recoveries.keys() {
            if let Some(point) = earliest_objection(*device, set, met)
                && contested.add(*device, point.position)
            {
                new = Some(new.map_or(point.position, |known| known.min(point.position)));
            }
        }
        new
    }
}

impl Recovery {
    /// Check the objections that name this: those of `named` that were not checked yet with every key,
    /// and the others with what came in `late`. Whether one counts that was not known, by the rule of
    /// [`crate::controller::first_objection`].
    fn judge(
        &mut self,
        named: &[&JournaledIdentity],
        late: &Late,
        set: &DeviceSet,
        journal: &JournalIndex<'_>,
    ) -> bool {
        let known = self.met;
        // Nothing behind the first one that counts changes anything.
        let end = known.map_or(named.len(), |(index, _)| index);
        let checked = self.checked.min(end);
        let again = checked > 0 && (late.devices || !late.codes.is_empty());
        if checked == end && !again {
            return false;
        }

        let fresh = self.renew(set);
        // Only these two dates matter. The server's clock may have been set back in between.
        let (at, ends) = (self.at.position, self.event.window_ends());
        let in_time = |entry: &JournaledIdentity| entry.position > at && entry.sequenced_at < ends;
        let start = if again { 0 } else { checked };
        for (index, entry) in named.iter().enumerate().take(end).skip(start) {
            let new = index >= checked;
            journal.step();
            self.checked = self.checked.max(index + 1);
            if !in_time(entry) {
                continue;
            }
            let counts = match &entry.event {
                IdentityEvent::Record(IdentityRecord::DeviceVeto(veto)) => {
                    let keys = if new { &self.keys } else { &fresh };
                    eligible_objection(set, veto, entry.point(), keys)
                }
                IdentityEvent::Record(IdentityRecord::RecoveryVeto(veto)) => {
                    let code = if new {
                        set.recovery_key_at(entry.point())
                    } else {
                        let mut codes = late.codes.iter().rev();
                        let code = codes.find(|(since, _)| *since < entry.position);
                        code.map(|(_, code)| *code)
                    };
                    crate::controller::recovery_objection(set, veto, entry.point(), code)
                }
                _ => false,
            };
            if counts {
                self.met = Some((index, entry.point()));
                break;
            }
        }
        self.met != known
    }

    /// Bring `keys` up to date with the chain. Returns those that are new.
    fn renew(&mut self, set: &DeviceSet) -> Vec<KeySince> {
        let mut fresh = Vec::new();
        let Some(recovered) = self.event.device else {
            return fresh;
        };
        let stale = std::mem::take(&mut self.stale);
        let (had, kept) = (self.keys.drain(..)).partition(|key| stale.contains(&key.device));
        self.keys = kept;
        let had: Vec<KeySince> = had;
        let had: HashSet<_> = had.iter().map(|key| (key.device, key.key)).collect();
        for device in stale {
            let keys = objects_with(set, device, self.at, recovered);
            let new = keys.iter().filter(|key| !had.contains(&(device, key.key)));
            fresh.extend(new.copied());
            self.keys.extend(keys);
        }
        fresh
    }
}

/// What `entry` names, where it objects to something.
fn target(entry: &JournaledIdentity) -> Option<[u8; 32]> {
    match &entry.event {
        IdentityEvent::Record(IdentityRecord::DeviceVeto(veto)) => Some(veto.statement.change),
        IdentityEvent::Record(IdentityRecord::RecoveryVeto(veto)) => Some(veto.statement.change),
        _ => None,
    }
}
