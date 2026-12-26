//! Shared device journal replay and ordering for readers, authorities and brokers (PRD §4.3–§4.7, §4.11).
use crate::{
    ContestedDevices, DeviceKeyRotation, DeviceSet, DeviceSetChange, IdentityError, IdentityEvent,
    IdentityRecord, JournalIndex, JournaledIdentity, Objections, RecoveryAnnouncement,
    RecoverySettlement,
};
use rtk_crypto::VerifyingKey;
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_types::{DeviceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
type Result<T> = std::result::Result<T, IdentityError>;

/// One entry of a principal's append-only device-set chain: a signed certificate and the key
/// that signed it (the admitting device or the recovery signer).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainEntry {
    /// The signed certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The admitting key.
    pub signer: VerifyingKey,
}

/// A device-set removal in its authenticated position relative to certificate admissions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRemoval {
    /// Number of certificates admitted before this removal.
    pub after_certificates: usize,
    /// Removal signed by an active device of this principal.
    pub removal: Signed<crate::DeviceSetRemoval>,
    /// The signing device's certified public key.
    pub signer: VerifyingKey,
}

/// An authenticated recovery-verifier rotation in the device-set history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryChange {
    /// Number of certificates already admitted when this change was sequenced.
    pub after_certificates: usize,
    /// Active device signing key.
    pub signer: VerifyingKey,
    /// Recovery-key rotation signed by the previous recovery key.
    pub rotation: Signed<crate::RecoveryKeyRotation>,
    /// Independent approval by the active device, under DEVICE_SET_RECOVERY_KEY_ROTATION.
    pub device_signature: rtk_crypto::Signature,
}

/// A device-key continuity rotation in its authenticated position relative to certificate
/// admissions (§4.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationRecord {
    /// Number of certificates admitted before this rotation.
    pub after_certificates: usize,
    /// The rotation, signed by the device's previous key.
    pub rotation: crate::DeviceKeyRotation,
}

/// The most entries that one list of a principal's facts has, but for new keys
/// ([`DeviceLists::has_room`]).
pub const LONGEST: usize = 4096;
/// How many recoveries with the recovery code count. Each uses up a code that a person wrote down.
pub const RECOVERIES: usize = 32;

/// Ordered records from which a reader rebuilds its device set.
#[derive(Clone, Default)]
pub struct DeviceLists {
    pub chain: Vec<ChainEntry>,
    pub removals: Vec<DeviceRemoval>,
    pub rotations: Vec<KeyRotationRecord>,
    pub recovery_changes: Vec<RecoveryChange>,
}
impl DeviceLists {
    /// Whether the recovery code may change behind this history, where that change follows
    /// `after_certificates` certificates and is dated `at`: later than every removal and every change
    /// of the code before it. A removal may be dated before the last change, by a device that did not
    /// know of it or whose clock is behind: it follows that one all the same.
    pub fn code_may_change_at(&self, after_certificates: usize, at: Timestamp) -> bool {
        let removed = (self.removals.iter())
            .map(|held| (held.after_certificates, held.removal.statement.removed_at));
        let changed = (self.recovery_changes.iter())
            .map(|held| (held.after_certificates, held.rotation.statement.rotated_at));
        removed
            .chain(changed)
            .all(|earlier| earlier < (after_certificates, at))
    }

    /// Whether one of its lists is longer than anything that is recorded.
    pub fn too_long(chain: usize, removals: usize, codes: usize, keys: usize) -> bool {
        chain > LONGEST || removals > LONGEST || codes > LONGEST || keys > 2 * LONGEST
    }

    /// Whether this history has room for `change` behind it. One that has none counts for nothing, and
    /// what comes behind it does.
    ///
    /// Everybody who reads a journal checks all of it, so whoever writes one could keep them busy. But
    /// somebody who stole a device can write to the journal of its owner too. So a removal always has
    /// room: there is at most one for each device. A list that is full still takes one new key from each
    /// device, because a device may have changed its key before it read that the list is full, and what
    /// it removes with that key has to count. And recoveries have room of their own.
    pub fn has_room(&self, change: &DeviceSetChange) -> bool {
        // Each recovery has one place in the chain and one among the codes.
        let recovered = || {
            let admitted = (self.chain.iter()).map(|held| held.certificate.statement.admitted_by);
            admitted
                .filter(|by| matches!(by, rtk_proto::Admitter::RecoverySigner(_)))
                .count()
        };
        let other = |held: usize| {
            held < LONGEST - RECOVERIES || held - recovered().min(held) < LONGEST - RECOVERIES
        };
        match change {
            DeviceSetChange::Admitted { certificate, .. } => {
                match certificate.statement.admitted_by {
                    rtk_proto::Admitter::RecoverySigner(_) => recovered() < RECOVERIES,
                    _ => other(self.chain.len()),
                }
            }
            DeviceSetChange::RecoveryRotated { .. } => other(self.recovery_changes.len()),
            DeviceSetChange::KeyRotated { rotation, .. } => {
                let beyond = self.rotations.iter().skip(LONGEST);
                self.rotations.len() < LONGEST
                    || (beyond.map(|held| held.rotation.device))
                        .all(|device| device != rotation.device)
            }
            DeviceSetChange::Removed { .. } | DeviceSetChange::RecoveryBound { .. } => true,
        }
    }
}
/// The keys of each removed device that had a new one after its removal.
pub type KeysOfRemoved = BTreeMap<DeviceId, OfRemoved>;

/// The keys that a removed device had after its removal.
#[derive(Clone)]
pub struct OfRemoved {
    /// The last one, and its date.
    pub last: VerifyingKey,
    since: Timestamp,
    all: HashSet<VerifyingKey>,
}

/// Whether `rotation` gives a removed device a new key as it could have before: signed with the last
/// key of that device, dated after it, and to a key that the device never had.
pub fn check_of_removed(
    set: &DeviceSet,
    of_removed: &mut KeysOfRemoved,
    rotation: &DeviceKeyRotation,
) -> Result<()> {
    let device = set
        .device(rotation.device)
        .filter(|device| !device.is_active())
        .ok_or(IdentityError::NotAdmitted)?;
    let keys = of_removed
        .entry(rotation.device)
        .or_insert_with(|| OfRemoved {
            last: device.current_key(),
            since: device.keyed_at(),
            all: HashSet::new(),
        });
    if rotation.old_key != keys.last
        || rotation.rotated_at <= keys.since
        || set.had(rotation.device, &rotation.new_key)
        || keys.all.contains(&rotation.new_key)
    {
        return Err(IdentityError::NotAdmitted);
    }
    rotation.verify()?;
    keys.last = rotation.new_key;
    keys.since = rotation.rotated_at;
    keys.all.insert(rotation.new_key);
    Ok(())
}
/// The certificate of the device that the journaled recovery `record` brings, and how it uses the code
/// up (§4.3, §4.6). `None` where it announces something else than that, because then it opens no window
/// to object either.
pub fn announced_device(
    record: &IdentityRecord,
) -> Option<(&Signed<DeviceCertificate>, &crate::SpentCode)> {
    let IdentityRecord::Recovery {
        announcement,
        certificate: Some(certificate),
        controllers,
        code: Some(code),
        ..
    } = record
    else {
        return None;
    };
    let device = &certificate.statement;
    let fits = code.check(certificate).is_ok()
        && device.admitted_by == Admitter::RecoverySigner(device.principal)
        && RecoveryAnnouncement::of_recovered(announcement, device, controllers.as_ref()).is_ok();
    fits.then_some((certificate, code))
}

/// A change of a principal's devices that no journal entry says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub change: DeviceSetChange,
    /// The certificate that a new key of a device followed where it was held or shown. An item that
    /// was sent before a later change is judged without that one, and with this key (§4.3).
    pub follows: Option<Signed<DeviceCertificate>>,
}

/// Where the lists of a principal's facts have each change.
#[derive(Clone, Default)]
pub struct Known {
    /// The place of each device in the chain.
    devices: HashMap<DeviceId, usize>,
    removed: HashSet<DeviceId>,
    /// The place of each new key of a device. It never has the same one twice.
    keys: HashMap<(DeviceId, VerifyingKey), usize>,
    /// The place of each next recovery code. None is in force twice.
    codes: HashMap<VerifyingKey, usize>,
}

impl Known {
    pub fn of(facts: &DeviceLists) -> Self {
        let mut known = Self::default();
        known.go_on(facts);
        known
    }

    /// Take in what came to `facts` at the end of its lists.
    fn go_on(&mut self, facts: &DeviceLists) {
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
    pub fn has(&self, facts: &DeviceLists, change: &DeviceSetChange) -> bool {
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

fn record_in(entry: &JournaledIdentity) -> Option<&IdentityRecord> {
    match &entry.event {
        IdentityEvent::Record(record) => Some(record),
        _ => None,
    }
}

fn device_of(entry: &ChainEntry) -> DeviceId {
    entry.certificate.statement.device
}

fn objects(record: &IdentityRecord) -> bool {
    matches!(
        record,
        IdentityRecord::DeviceVeto(_) | IdentityRecord::RecoveryVeto(_)
    )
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
pub struct History<'a> {
    /// Applied changes in replay order, including their source journal positions.
    pub applied: Vec<(u64, DeviceSetChange)>,
    position: u64,
    ignored: BTreeSet<u64>,
    pub facts: DeviceLists,
    /// Where `facts` have what.
    known: Known,
    pub set: DeviceSet,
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

impl<'a> History<'a> {
    /// Replay from the original certificate attested by a verified directory
    /// publication (§4.6). The broker takes the authority's admission as given.
    pub fn listed(
        first: &Signed<DeviceCertificate>,
        code: Option<VerifyingKey>,
        now: Timestamp,
        index: &'a JournalIndex<'a>,
    ) -> Result<Self> {
        let set = DeviceSet::first(first.clone(), code, None)?;
        Ok(Self::new(
            set,
            ChainEntry {
                certificate: first.clone(),
                signer: first.statement.device_key,
            },
            now,
            false,
            index,
        ))
    }

    /// Begin from the enrolled device. The caller checks the original enrollment and first code.
    pub fn new(
        set: DeviceSet,
        first: ChainEntry,
        now: Timestamp,
        contradicted: bool,
        index: &'a JournalIndex<'a>,
    ) -> Self {
        let facts = DeviceLists {
            chain: vec![first],
            ..Default::default()
        };
        let principal = set.principal();
        Self {
            known: Known::of(&facts),
            facts,
            set,
            of_removed: KeysOfRemoved::new(),
            now,
            contradicted,
            index,
            objections: Objections::of(
                index,
                principal,
                rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
            ),
            counted: Vec::new(),
            came: Vec::new(),
            applied: Vec::new(),
            position: 0,
            ignored: BTreeSet::new(),
        }
    }

    /// This history with every entry of `read` that counts. Whom an objection meets joins `contested`.
    pub fn follow(
        &self,
        read: &[JournaledIdentity],
        contested: &mut ContestedDevices,
        initial: Option<&rtk_proto::ControllerSet>,
        root: Option<&crate::OrgRoot>,
    ) -> Result<Self> {
        let mut start = self.clone();
        let check = read
            .iter()
            .any(|e| matches!(record_in(e), Some(IdentityRecord::Settlement(_))));
        // An objection can turn out to count only later, as where the entry that let its signer in
        // stands behind it. What was taken on without it in between counts for nothing then, so all of
        // it is taken again with the objection known.
        'again: loop {
            let mut history = start.clone();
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
            if check && let Some(initial_set) = initial {
                let now = read
                    .iter()
                    .map(|e| e.sequenced_at)
                    .fold(self.now, Timestamp::max);
                let cx = crate::IdentityContext {
                    owner: history.set.principal(),
                    device_set: &history.set,
                    initial_set,
                    root,
                    bindings: &[],
                    kt_head_at: now,
                    kt_max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
                    window: rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
                    suspect: &[],
                    recorded: &[],
                    verifier: None,
                };
                let before = start.ignored.len();
                crate::journal::replay_checking(read, &cx, now, &mut start.ignored)?;
                if start.ignored.len() != before {
                    *contested = ContestedDevices::default();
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
        let Some(since) = met? else {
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
        self.position = entry.position;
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
    pub fn go_on(
        &self,
        journal: &[JournaledIdentity],
        from: usize,
        known: &BTreeSet<DeviceId>,
        told: Vec<Told>,
        contested: &mut ContestedDevices,
    ) -> Result<(Self, usize)> {
        let waits = |entry: &JournaledIdentity| {
            matches!(record_in(entry), Some(IdentityRecord::Settlement(_)))
                || matches!(
                    record_in(entry),
                    Some(IdentityRecord::Recovery { certificate: Some(certificate), .. })
                        if !known.contains(&certificate.statement.device)
                )
        };
        let (read, ahead) = journal
            .split_at_checked(from)
            .ok_or(IdentityError::Invalid("journal cursor"))?;
        // A card can supply the missing target of a removal. It cannot supply
        // the signer's authority to remove another device from the journal.
        let mut told = told;
        for entry in read {
            if let Some(IdentityRecord::DeviceSet(
                change @ DeviceSetChange::Removed { removal, signer },
            )) = record_in(entry)
                && self.set.device(removal.statement.device).is_none()
                && self.set.active_with(signer).is_some()
                && !contested.void(change, entry.position, &self.set)
            {
                told.push(Told {
                    change: change.clone(),
                    follows: None,
                });
            }
        }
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
        self.position = u64::MAX;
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

    pub fn has(&self, record: &IdentityRecord) -> bool {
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
            Some(IdentityRecord::Settlement(settlement))
                if !self.ignored.contains(&entry.position) =>
            {
                self.settle(settlement)
            }
            Some(record @ IdentityRecord::Recovery { announcement, .. })
                if announcement.statement.proposed_at <= entry.sequenced_at =>
            {
                self.recover(record)
            }
            _ => Tried::Never,
        }
    }

    /// Consent covers both operations. A missing dependency defers both.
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
        let before = self.clone();
        for change in settlement.changes() {
            let tried = self.change(&change, None);
            if !matches!(tried, Tried::Counts) {
                *self = before;
                return tried;
            }
        }
        Tried::Counts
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
        let (certificate, code) = announced_device(record)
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
    pub fn ignored(&self, record: &IdentityRecord) -> Option<Option<String>> {
        self.recovery(record).err().map(|why| why.1)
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
            self.applied.push((self.position, change.clone()));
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
        rotation: &crate::DeviceKeyRotation,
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

/// The first binding signed by the enrollment device and whether it preceded every
/// further admission. A gap before this position must be filled before using it (§4.6).
pub fn first_binding<'a>(
    journal: &'a [JournaledIdentity],
    first: &DeviceCertificate,
) -> Option<(u64, &'a Signed<crate::RecoveryBinding>, bool)> {
    let mut alone = true;
    for entry in journal {
        match record_in(entry) {
            Some(IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound { binding }))
                if binding.statement.principal == first.principal
                    && binding.statement.bound_at >= first.issued_at
                    && binding.verify(&first.device_key).is_ok() =>
            {
                return Some((entry.position, binding, alone));
            }
            Some(
                IdentityRecord::DeviceSet(DeviceSetChange::Admitted { .. })
                | IdentityRecord::Recovery {
                    certificate: Some(_),
                    ..
                },
            ) => alone = false,
            _ => {}
        }
    }
    None
}

/// §4.5, §8.6. Allow five minutes to decide a request already signed when
/// the journal replaced the key. The date on the rotation cannot move this cut.
pub fn previous_key_may_burn(
    replaced: Timestamp,
    requested: Timestamp,
    decided: Timestamp,
) -> bool {
    requested <= replaced && decided <= replaced.saturating_add(rtk_types::DurationMs::from_mins(5))
}
