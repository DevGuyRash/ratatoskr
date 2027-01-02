//! Shared device journal replay and ordering for readers, authorities and brokers (PRD §4.3–§4.7, §4.11).
use crate::core::DeviceSetEntryKind;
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
    pub proof: crate::DeviceProof,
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
    /// Where the signer removed a device that was not there yet: the number of certificates then. It
    /// had to be entitled there, and not where the device came in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_after: Option<usize>,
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
    /// The transition, signed by both keys.
    pub rotation: crate::DeviceKeyRotation,
}

/// The most entries that one list of a principal's facts has, but for devices and new keys
/// ([`DeviceLists::has_room`]).
pub const LONGEST: usize = 4096;
/// The most devices, removed ones among them. The authority names all that are left in one record of
/// the transparency log, with a custodian for each, and that has to stay under 1 MiB (§7.6).
pub const DEVICES: usize = 1024;
/// How many recoveries with the recovery code count. Each uses up a code that a person wrote down.
pub const RECOVERIES: usize = 32;

/// Which lifetime limit the principal reached (§4.3, §4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum HistoryLimit {
    #[error("linked devices")]
    Linked,
    #[error("recoveries")]
    Recoveries,
    #[error("recovery code changes")]
    Codes,
    #[error("key changes for this device")]
    Keys,
}

impl HistoryLimit {
    pub fn explanation(self) -> String {
        format!(
            "This identity has reached its limit on {self}. Removing devices does not free space. Ask your organization to issue a new identity."
        )
    }
}

/// Count all admissions, including those removed since. Each recovery also
/// spends one of the reserved code changes.
pub fn check_devices(
    admissions: impl IntoIterator<Item = Admitter>,
) -> std::result::Result<usize, HistoryLimit> {
    check_with_listings(admissions, 0)
}

fn check_with_listings(
    admissions: impl IntoIterator<Item = Admitter>,
    mut linked: usize,
) -> std::result::Result<usize, HistoryLimit> {
    let mut recovered = 0;
    for by in admissions {
        if matches!(by, Admitter::RecoverySigner(_)) {
            recovered += 1;
            if recovered > RECOVERIES {
                return Err(HistoryLimit::Recoveries);
            }
        } else {
            linked += 1;
            if linked > DEVICES - RECOVERIES {
                return Err(HistoryLimit::Linked);
            }
        }
    }
    Ok(recovered)
}

/// Ordered records from which a reader rebuilds its device set.
#[derive(Clone, Default)]
pub struct DeviceLists {
    pub chain: Vec<ChainEntry>,
    pub removals: Vec<DeviceRemoval>,
    pub rotations: Vec<KeyRotationRecord>,
    pub recovery_changes: Vec<RecoveryChange>,
    /// The objection windows of the principal's credential.
    pub objection_windows: rtk_proto::ObjectionWindows,
}
impl DeviceLists {
    /// Whether one of its lists is longer than anything that is recorded.
    pub fn too_long(chain: usize, removals: usize, codes: usize, keys: usize) -> bool {
        chain > DEVICES || removals > LONGEST || codes > LONGEST || keys > LONGEST + DEVICES
    }

    /// Category limits on a complete history, also when imported in one piece.
    pub fn check_limits(
        chain: &[ChainEntry],
        codes: usize,
        keys: &[KeyRotationRecord],
    ) -> std::result::Result<(), HistoryLimit> {
        let recovered = check_devices(chain.iter().map(|e| e.certificate.statement.admitted_by))?;
        check_codes(codes, recovered)?;
        let mut extra = HashSet::new();
        if keys
            .iter()
            .skip(LONGEST)
            .any(|r| !extra.insert(r.rotation.device))
        {
            return Err(HistoryLimit::Keys);
        }
        Ok(())
    }

    /// Removals always fit. Beyond the ordinary key budget, allow one last
    /// rotation per device so a removal it already signed still counts.
    pub fn require_room(&self, change: &DeviceSetChange) -> std::result::Result<(), HistoryLimit> {
        self.room_with(change, 0)
    }

    fn room_with(
        &self,
        change: &DeviceSetChange,
        listed: usize,
    ) -> std::result::Result<(), HistoryLimit> {
        let admissions = self
            .chain
            .iter()
            .map(|e| e.certificate.statement.admitted_by);
        match change {
            DeviceSetChange::Admitted { certificate, .. } => {
                let by = certificate.statement.admitted_by;
                if self.chain.len() + listed >= DEVICES - RECOVERIES
                    || matches!(by, Admitter::RecoverySigner(_))
                {
                    check_with_listings(admissions.chain([by]), listed)?;
                }
            }
            DeviceSetChange::RecoveryRotated { .. }
                if self.recovery_changes.len() >= LONGEST - RECOVERIES =>
            {
                check_codes(self.recovery_changes.len() + 1, check_devices(admissions)?)?;
            }
            DeviceSetChange::KeyRotated { rotation, .. }
                if self
                    .rotations
                    .iter()
                    .skip(LONGEST)
                    .any(|held| held.rotation.device == rotation.device) =>
            {
                return Err(HistoryLimit::Keys);
            }
            _ => {}
        }
        Ok(())
    }

    pub fn has_room(&self, change: &DeviceSetChange) -> bool {
        self.require_room(change).is_ok()
    }
}

/// Each recovery uses a reserved slot for its own code change.
pub fn check_codes(codes: usize, recovered: usize) -> std::result::Result<(), HistoryLimit> {
    if codes.saturating_sub(recovered) > LONGEST - RECOVERIES {
        return Err(HistoryLimit::Codes);
    }
    Ok(())
}

/// The keys of each removed device that had a new one after its removal.
pub type KeysOfRemoved = BTreeMap<DeviceId, OfRemoved>;

/// The keys that a removed device had after its removal.
#[derive(Clone)]
pub struct OfRemoved {
    /// The last one, and its date.
    pub last: VerifyingKey,
    since: Timestamp,
}

/// Whether `rotation` gives a removed device a new key as it could have before: signed with the last
/// key of that device, dated after it, and to a key unused in this set.
pub fn check_of_removed(
    set: &mut DeviceSet,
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
        });
    if rotation.old_key != keys.last || rotation.rotated_at <= keys.since {
        return Err(IdentityError::NotAdmitted);
    }
    rotation.verify(set.principal())?;
    set.claim(rotation.device, rotation.new_key)?;
    keys.last = rotation.new_key;
    keys.since = rotation.rotated_at;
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
            DeviceSetChange::Admitted {
                certificate,
                signer,
                proof,
            } => {
                let place = self.devices.get(&certificate.statement.device);
                place.is_some_and(|place| {
                    let entry = &facts.chain[*place];
                    entry.certificate == *certificate
                        && entry.signer == *signer
                        && entry.proof == *proof
                })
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

/// The code in force and each handover, shared by members and the broker (§4.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeHistory {
    pub(crate) first: Option<VerifyingKey>,
    current: Option<VerifyingKey>,
    changed_at: Option<Timestamp>,
    pub(crate) entries: HashMap<VerifyingKey, usize>,
}

/// Whether a change can be judged now, must wait, or has missed its turn.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Predecessor {
    Current,
    Future(VerifyingKey),
    Past,
}

impl CodeHistory {
    pub fn new(first: Option<VerifyingKey>) -> Self {
        Self {
            first,
            current: first,
            ..Self::default()
        }
    }

    pub fn current(&self) -> Option<VerifyingKey> {
        self.current
    }

    pub(crate) fn had(&self, key: &VerifyingKey) -> bool {
        self.first == Some(*key) || self.entries.contains_key(key)
    }

    pub fn predecessor(&self, rotation: &crate::RecoveryKeyRotation) -> Predecessor {
        match rotation.old_key {
            Some(old) if Some(old) != self.current && self.had(&old) => Predecessor::Past,
            Some(old) if Some(old) != self.current => Predecessor::Future(old),
            _ if self.current.is_some() => Predecessor::Current,
            _ => Predecessor::Past,
        }
    }

    pub fn may_follow(&self, rotation: &crate::RecoveryKeyRotation) -> bool {
        // Current handovers bind their predecessor in both signatures. Only legacy
        // handovers depend on the clock for an ordering check.
        !self.had(&rotation.new_key)
            && match rotation.old_key {
                Some(old) => self.current == Some(old),
                None => self
                    .changed_at
                    .is_none_or(|last| last < rotation.rotated_at),
            }
    }

    /// Record a verified handover at its index in the caller's history.
    pub fn record(&mut self, rotation: &crate::RecoveryKeyRotation, index: usize) {
        self.current = Some(rotation.new_key);
        self.changed_at = Some(rotation.rotated_at);
        self.entries.insert(rotation.new_key, index);
    }

    pub fn has_room(&self, recoveries: usize) -> bool {
        check_codes(self.entries.len() + 1, recoveries).is_ok()
    }
}

/// What has to come before a change that does not check yet can count.
///
/// A change is tried again only then, and each of these comes once. Whoever fills a journal with
/// changes that never count would otherwise have every one of them tried after each that does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Awaits {
    /// A device has this as its current key.
    Key(VerifyingKey),
    /// The same for a device that no recovery brought.
    OwnKey(VerifyingKey),
    /// This device has this as its current key, or as its last where it is removed.
    KeyOf(DeviceId, VerifyingKey),
    /// This device is there.
    Device(DeviceId),
    /// This recovery code is in force.
    Code(VerifyingKey),
}

/// What became of a change that was tried.
#[expect(
    clippy::large_enum_variant,
    reason = "an answer is made once for each change tried and matched at once"
)]
enum Tried {
    /// It counts now.
    Counts,
    Awaits(Awaits),
    /// Nothing that can still come makes it count.
    Never,
}

/// The entries of a journal that did not count when they were tried, by their index in it.
#[derive(Default)]
pub struct Waiting {
    by: HashMap<Awaits, Vec<usize>>,
    /// Those that what they awaited came for, with that.
    ready: BTreeMap<usize, Awaits>,
}

impl Waiting {
    /// A newly ready entry can stand before the one that just ran.
    pub fn pop(&mut self) -> Option<(usize, Awaits)> {
        self.ready.pop_first()
    }

    pub fn put(&mut self, index: usize, awaits: Awaits) {
        self.by.entry(awaits).or_default().push(index);
    }

    pub fn wake(&mut self, came: impl IntoIterator<Item = Awaits>) {
        for came in came {
            let waited = self.by.remove(&came).into_iter().flatten();
            self.ready.extend(waited.map(|index| (index, came)));
        }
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

/// Why a journaled recovery counts for nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoredRecovery {
    /// What it announces does not fit together.
    Unfitting,
    /// The identity has that device already.
    KnownDevice,
    /// The identity has used that device key already.
    UsedKey,
    /// The principal has no recovery code.
    NoCode,
    /// Its journal names another first recovery code than this device was told.
    OtherCode,
    /// The device that decides ended the recovery code.
    CodeEnded,
    /// It does not check against the recovery code in force.
    Unchecked,
    /// The identity was recovered too often.
    TooOften,
}

/// A principal's history and the device set it makes, taken further one change at a time.
#[derive(Clone)]
pub struct History<'a> {
    /// Applied changes in replay order, including their source journal positions.
    pub applied: Vec<(u64, DeviceSetChange)>,
    /// The position that is gone through now. What counts counts here, also where it stands before and
    /// waited until now.
    position: u64,
    /// Since where the recovery code is void: it settles nothing behind that and brings no device.
    voids: std::collections::BTreeSet<u64>,
    restored: u64,
    /// The last position where the recovery code settled something or brought a device.
    used_code: Option<u64>,
    /// The removals of devices that are not there yet, with their decision positions.
    ahead: HashMap<DeviceId, (u64, DeviceRemoval)>,
    pub facts: DeviceLists,
    listed: usize,
    /// Where `facts` have what.
    known: Known,
    pub set: DeviceSet,
    of_removed: KeysOfRemoved,
    now: Timestamp,
    /// Whether the journal names another first recovery code than this endpoint was told. Then neither
    /// lets anybody in.
    contradicted: bool,
    initial: Option<rtk_proto::ControllerSet>,
    root: Option<crate::OrgRoot>,
    index: &'a JournalIndex<'a>,
    objections: Objections<'a>,
    /// The key that decided each change that was taken on, and the position of that.
    counted: Vec<(u64, VerifyingKey)>,
    /// What came with the changes since anybody asked, for those that await it.
    came: Vec<Awaits>,
}

/// Replay the broker's journal from the authority's first listings. Keep unsigned
/// directory views out of the signed chain and return only the changes that counted.
pub fn listed_changes(
    principal: rtk_types::PrincipalId,
    listed: &[DeviceCertificate],
    code: Option<VerifyingKey>,
    windows: &rtk_proto::ObjectionWindows,
    entries: &[JournaledIdentity],
    now: Timestamp,
) -> Result<Vec<(u64, DeviceSetChange)>> {
    check_devices(listed.iter().map(|c| c.admitted_by))
        .map_err(|_| IdentityError::DeviceSetConflict)?;
    let mut set = DeviceSet::empty(principal, code, None);
    for cert in listed {
        set.listed(cert.clone())?;
    }
    let index = JournalIndex::of(entries);
    let history = History::start(
        set,
        DeviceLists {
            objection_windows: windows.clone(),
            ..Default::default()
        },
        now,
        false,
        &index,
    );
    let read = history.follow(entries, &mut ContestedDevices::default(), None, None)?;
    Ok(read.applied)
}

impl<'a> History<'a> {
    /// Replay from the original certificate attested by a verified directory
    /// publication (§4.6). The broker takes the authority's admission as given.
    pub fn listed(
        first: &Signed<DeviceCertificate>,
        code: Option<VerifyingKey>,
        windows: rtk_proto::ObjectionWindows,
        now: Timestamp,
        index: &'a JournalIndex<'a>,
    ) -> Result<Self> {
        let set = DeviceSet::first(first.clone(), code, None)?;
        Ok(Self::new(
            set,
            ChainEntry {
                proof: crate::DeviceProof::Enrollment,
                certificate: first.clone(),
                signer: first.statement.device_key,
            },
            windows,
            now,
            false,
            index,
        ))
    }

    /// Include the authority's authenticated external roles when replay starts from KT.
    pub fn with_credential(mut self, credential: &rtk_proto::PrincipalCredential) -> Result<Self> {
        self.set = self.set.with_enrolled_controllers(credential)?;
        Ok(self)
    }

    /// Begin from the enrolled device. The caller checks the original enrollment and first code.
    pub fn new(
        set: DeviceSet,
        first: ChainEntry,
        windows: rtk_proto::ObjectionWindows,
        now: Timestamp,
        contradicted: bool,
        index: &'a JournalIndex<'a>,
    ) -> Self {
        let facts = DeviceLists {
            chain: vec![first],
            objection_windows: windows,
            ..Default::default()
        };
        Self::start(set, facts, now, contradicted, index)
    }

    fn start(
        mut set: DeviceSet,
        facts: DeviceLists,
        now: Timestamp,
        contradicted: bool,
        index: &'a JournalIndex<'a>,
    ) -> Self {
        let principal = set.principal();
        set.objection_windows.clone_from(&facts.objection_windows);
        Self {
            listed: set.ever().count().saturating_sub(facts.chain.len()),
            known: Known::of(&facts),
            objections: Objections::of(index, principal, facts.objection_windows.clone()),
            facts,
            set,
            of_removed: KeysOfRemoved::new(),
            now,
            contradicted,
            initial: None,
            root: None,
            index,
            counted: Vec::new(),
            came: Vec::new(),
            applied: Vec::new(),
            position: 0,
            voids: Default::default(),
            restored: 0,
            used_code: None,
            ahead: HashMap::new(),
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
        start.initial = initial.cloned();
        start.set.enrolled_controllers = initial.cloned();
        start.root = root.cloned();
        start.set.history_root = root.cloned();
        // An objection can turn out to count only later, as where the entry that let its signer in
        // stands behind it. What was taken on without it in between counts for nothing then, so all of
        // it is taken again with the objection known.
        'again: loop {
            let mut history = start.clone();
            let mut waiting = Waiting::default();
            for index in 0..read.len() {
                let changed = history.try_and_drain(index, read, &mut waiting, contested);
                if history.met(index, changed, contested) {
                    continue 'again;
                }
            }
            // Only the removal of a contested device voids a code.
            let Some(initial_set) = initial.filter(|_| !contested.is_empty()) else {
                return Ok(history);
            };
            let cx = crate::IdentityContext::for_history(&history.set, initial_set, root, self.now);
            // Learn one cutoff at a time. Excluding a void code may also invalidate
            // a later contest. An independent replacement only restores future use.
            let voids = crate::journal::code_voids(read, &cx)?;
            if let Some(since) = voids.into_iter().find(|at| !start.voids.contains(at)) {
                start.voids.insert(since);
                if history.used_code.is_some_and(|last| last > since) {
                    *contested = ContestedDevices::default();
                    continue 'again;
                }
                history.voids.insert(since);
            }
            return Ok(history);
        }
    }

    /// Look at the objections up to the one at `index` of the journal, where `changed` says whether
    /// anything changed. Whether one that was not known voids what was taken on.
    fn met(&mut self, index: usize, changed: bool, contested: &mut ContestedDevices) -> bool {
        let met = (self.objections).read(index, changed, &mut self.set, contested);
        let Some(since) = met else {
            return false;
        };
        let mut counted = self.counted.iter();
        counted.any(|(position, signer)| {
            *position > since && contested.voids(signer, *position, &self.set)
        })
    }

    /// Finish each journal position before a later entry can replace a key
    /// that has just become usable. Both the prefix and early notices do this.
    fn try_and_drain(
        &mut self,
        index: usize,
        journal: &[JournaledIdentity],
        waiting: &mut Waiting,
        contested: &ContestedDevices,
    ) -> bool {
        self.position = journal[index].position;
        let changed = self.tries((index, None), journal, waiting, contested);
        // Each change can wake an earlier entry. Always take the first ready one.
        while let Some((next, came)) = waiting.pop() {
            self.tries((next, Some(came)), journal, waiting, contested);
        }
        changed
    }

    /// Try the entry of the `journal` at that index, for which something `came`, behind all this.
    /// Whether it counts now. If not it goes to those that are `waiting`. What came is gone again where
    /// an earlier entry took it away: then this one stands behind that and counts for nothing.
    fn tries(
        &mut self,
        (index, came): (usize, Option<Awaits>),
        journal: &[JournaledIdentity],
        waiting: &mut Waiting,
        contested: &ContestedDevices,
    ) -> bool {
        let entry = &journal[index];
        let role = match record_in(entry) {
            Some(IdentityRecord::Recovery {
                code: Some(code), ..
            }) => code.rotation.statement.role.as_deref(),
            Some(IdentityRecord::Settlement(held)) => held.rotation.statement.role.as_deref(),
            _ => None,
        };
        if role.is_some_and(|role| {
            !role.recorded(&self.set, journal[..index].iter(), entry.sequenced_at)
        }) {
            return false;
        }
        if let Some(IdentityRecord::DeviceSet(change)) = record_in(&journal[index])
            && !self.authorized_change(change, &journal[..index], Some(journal[index].sequenced_at))
        {
            return false;
        }
        let before = self.applied.len();
        if let Tried::Awaits(awaits) = self.take(&journal[index], contested)
            && came != Some(awaits)
        {
            waiting.put(index, awaits);
        }
        let changed = self.applied.len() != before;
        if changed {
            waiting.wake(self.came.drain(..));
        }
        changed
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
        let ahead = journal
            .get(from..)
            .ok_or(IdentityError::Invalid("journal cursor"))?;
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
            history.take_told(&mut left, contested, &journal[..from]);
            for (index, entry) in (from..).zip(ahead) {
                let took =
                    !waits(entry) && history.try_and_drain(index, journal, &mut waiting, contested);
                if history.met(index, took, contested) {
                    continue 'again;
                }
            }
            loop {
                let mut changed = history.take_told(&mut left, contested, &journal[..from]);
                waiting.wake(history.came.drain(..));
                while let Some((next, came)) = waiting.pop() {
                    if history.tries((next, Some(came)), journal, &mut waiting, contested) {
                        changed = true;
                        if history.met(next, true, contested) {
                            continue 'again;
                        }
                    }
                }
                if changed
                    && let Some(objection) = last_objection
                    && history.met(objection, true, contested)
                {
                    continue 'again;
                }
                if !changed {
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
    fn take_told(
        &mut self,
        left: &mut Left,
        contested: &ContestedDevices,
        prefix: &[JournaledIdentity],
    ) -> bool {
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
                    && self.authorized_change(&next.change, prefix, None)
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

    fn authorized_change(
        &self,
        change: &DeviceSetChange,
        prefix: &[JournaledIdentity],
        receipt: Option<Timestamp>,
    ) -> bool {
        if matches!(change,DeviceSetChange::RecoveryRotated {rotation,..} if rotation.statement.role.is_some())
        {
            // The mandate may accompany only its atomic admission or settlement.
            return false;
        }
        if let DeviceSetChange::RecoveryRotated { rotation, .. } = change
            && let Some(proof) = &rotation.statement.controllers
        {
            let (Some(initial_set), Some(now)) = (&self.initial, receipt) else {
                return false;
            };
            let cx = crate::IdentityContext::for_history(
                &self.set,
                initial_set,
                self.root.as_ref(),
                now,
            );
            let Ok(bindings) =
                proof.bindings(self.set.principal(), initial_set, self.root.as_ref())
            else {
                return false;
            };
            let cx = crate::IdentityContext {
                bindings: &bindings,
                ..cx
            };
            return crate::replay_identity(prefix, &cx, now)
                .is_ok_and(|state| proof.effective(&rotation.statement, &state, now));
        }
        let DeviceSetChange::Removed { removal, signer } = change else {
            return true;
        };
        let Some(initial_set) = &self.initial else {
            return true;
        };
        let device = removal.statement.device;
        // A public decision survives an omitted standing. A claimed approval
        // must also verify when neither declaration has reached this reader.
        let claimed = removal.statement.ground.is_some();
        if !claimed
            && !prefix
                .iter()
                .filter_map(record_in)
                .any(|record| match record {
                    IdentityRecord::Posture {
                        status: Some(status),
                        ..
                    } => status.statement.deciding == Some(device),
                    IdentityRecord::DeviceStanding(s) => s.statement.device == device,
                    IdentityRecord::Recovery {
                        controllers: Some(c),
                        ..
                    } => c.standing.statement.device == device,
                    _ => false,
                })
        {
            return true;
        }
        let owner = self.set.principal();
        let now = receipt.unwrap_or(self.now);
        let windows = &self.set.objection_windows;
        let root = self.root.as_ref();
        let Ok(custody) = crate::replay_custody(prefix, owner, &self.set, root, windows, now)
        else {
            return false;
        };
        let cx = crate::IdentityContext::for_history(&self.set, initial_set, root, now);
        let Ok(state) = crate::replay_identity(prefix, &cx, now) else {
            return false;
        };
        if !claimed
            && !state.controller_set.as_ref().is_some_and(|set| {
                custody.holds_controllers(device, set)
                    || prefix.iter().any(|entry| {
                        let Some(IdentityRecord::Posture {
                            status: Some(status),
                            ..
                        }) = record_in(entry)
                        else {
                            return false;
                        };
                        status.statement.deciding == Some(device)
                            && &status.statement.set == set
                            && root.is_some_and(|root| {
                                crate::ControllerStatus::verify(
                                    status,
                                    owner,
                                    root,
                                    entry.sequenced_at,
                                )
                                .is_ok()
                            })
                    })
            })
        {
            return true;
        }
        // A broadcast has no authoritative sequencing time. Recovery consent is checked only
        // on the joint Settlement entry, never on a separate removal bearing its label.
        let Some(at) = receipt else { return false };
        match &removal.statement.ground {
            Some(crate::RemovalGround::Administrator) => {
                self.facts.chain.first().is_some_and(|first| {
                    self.set.active_with(signer) == Some(first.certificate.statement.device)
                })
            }
            Some(ground) => self
                .set
                .device(device)
                .is_some_and(|d| ground.confirms(owner, device, &d.current_key(), at)),
            None => false,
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
                if recovered || contested.void(change, self.position, &self.set) {
                    return Tried::Never;
                }
                let tried = self.change(change, None);
                if matches!(tried, Tried::Counts) {
                    self.count(change, self.position);
                }
                tried
            }
            Some(IdentityRecord::Settlement(settlement)) => self.settle(settlement),
            Some(record @ IdentityRecord::Recovery { announcement, .. })
                if !announcement
                    .statement
                    .proposed_at
                    .is_ahead_of(entry.sequenced_at) =>
            {
                self.recover(record)
            }
            _ => Tried::Never,
        }
    }

    /// Whether the recovery code is void here.
    fn void(&self) -> bool {
        self.voids
            .range(..self.position)
            .next_back()
            .is_some_and(|since| *since > self.restored)
    }

    fn code_awaited(&self, rotation: &crate::RecoveryKeyRotation) -> Option<Tried> {
        match self.set.codes.predecessor(rotation) {
            Predecessor::Current => None,
            Predecessor::Future(key) => Some(Tried::Awaits(Awaits::Code(key))),
            Predecessor::Past => Some(Tried::Never),
        }
    }

    /// The code and a surviving device agreed to a single decision (§4.6).
    /// Neither half counts if the code cannot rotate or the removal fails.
    fn settle(&mut self, settlement: &RecoverySettlement) -> Tried {
        let target = settlement.removed();
        let gone = (self.set.device(target))
            .map_or(self.set.removed_ahead(target), |device| !device.is_active());
        if gone || (self.void() && settlement.rotation.statement.role.is_none()) {
            return Tried::Never;
        }
        if let Some(why) = self.code_awaited(&settlement.rotation.statement) {
            return why;
        }
        // Nobody who came in through a recovery settles anything.
        let by = self.set.active_with(&settlement.signer);
        if by.is_none_or(|by| self.set.recovered_through(by).is_some()) {
            return Tried::Awaits(Awaits::OwnKey(settlement.signer));
        }
        let code = self.set.recovery_key();
        if code.is_none_or(|code| settlement.check(&self.set, &code).is_err()) {
            return Tried::Never;
        }
        let before = self.clone();
        for change in &settlement.changes() {
            if !matches!(self.checked(change, None), Tried::Counts) {
                *self = before;
                return Tried::Never;
            }
        }
        self.used_code = Some(self.position);
        Tried::Counts
    }

    /// Let in the device that the recovery `record` brings, and put the next code in force with it.
    /// Where either does not check, neither counts.
    fn recover(&mut self, record: &IdentityRecord) -> Tried {
        let Ok([admitted, next]) = self.recovery(record) else {
            return Tried::Never;
        };
        let before = self.clone();
        for change in [&admitted, &next] {
            if !matches!(self.checked(change, None), Tried::Counts) {
                *self = before;
                return Tried::Never;
            }
        }
        self.used_code = Some(self.position);
        if let DeviceSetChange::Admitted { certificate, .. } = &admitted {
            self.arrived(certificate.statement.device);
        }
        Tried::Counts
    }

    /// What the recovery `record` changes behind all this, or why it counts for nothing here. It does
    /// not wait for its code: the 72 hours to object begin where it stands, and nobody could object to it before it counts (§4.6).
    fn recovery(
        &self,
        record: &IdentityRecord,
    ) -> std::result::Result<[DeviceSetChange; 2], IgnoredRecovery> {
        let (certificate, code) = announced_device(record).ok_or(IgnoredRecovery::Unfitting)?;
        if self.set.device(certificate.statement.device).is_some() {
            return Err(IgnoredRecovery::KnownDevice);
        }
        if self
            .set
            .device_with(&certificate.statement.device_key)
            .is_some()
        {
            return Err(IgnoredRecovery::UsedKey);
        }
        let code_key = self.set.recovery_key().ok_or(IgnoredRecovery::NoCode)?;
        let signer = code
            .rotation
            .statement
            .role
            .as_ref()
            .map_or(code_key, |role| role.mandate.delegate);
        if self.contradicted {
            return Err(IgnoredRecovery::OtherCode);
        }
        if self.void() && code.rotation.statement.role.is_none() {
            return Err(IgnoredRecovery::CodeEnded);
        }
        if code.signer != signer || !self.set.code_may_follow(&code.rotation.statement) {
            return Err(IgnoredRecovery::Unchecked);
        }
        let IdentityRecord::Recovery { announcement, .. } = record else {
            return Err(IgnoredRecovery::Unfitting);
        };
        let admitted = DeviceSetChange::Admitted {
            proof: crate::DeviceProof::recovery(announcement, &code.rotation.statement),
            certificate: certificate.clone(),
            signer,
        };
        if !self.facts.has_room(&admitted) {
            return Err(IgnoredRecovery::TooOften);
        }
        let next = DeviceSetChange::RecoveryRotated {
            rotation: code.rotation.clone(),
            device_signature: code.device_signature,
            signer: certificate.statement.device_key,
        };
        Ok([admitted, next])
    }

    /// Why the recovery `record` counts for nothing behind all this, if it is one.
    pub fn ignored(&self, record: &IdentityRecord) -> Option<IgnoredRecovery> {
        self.recovery(record).err()
    }

    /// Try whether `change` checks behind all this. If it does it is behind it now. A new key goes
    /// behind the certificate it `follows` where that changes nothing else.
    fn change(
        &mut self,
        change: &DeviceSetChange,
        follows: Option<&Signed<DeviceCertificate>>,
    ) -> Tried {
        let tried = self.checked(change, follows);
        if let DeviceSetChange::Admitted { certificate, .. } = change
            && matches!(tried, Tried::Counts)
        {
            self.arrived(certificate.statement.device);
        }
        tried
    }

    /// Remove `device`, which came in, where somebody removed it before.
    fn arrived(&mut self, device: DeviceId) {
        if let Some((decided, removal)) = self.ahead.remove(&device)
            && self.set.remove_ahead(device)
        {
            self.facts.removals.push(DeviceRemoval {
                after_certificates: self.facts.chain.len(),
                ..removal
            });
            self.took(decided);
        }
    }

    /// Look the last change up from now on, and place it in the journal.
    fn took(&mut self, position: u64) {
        self.known.go_on(&self.facts);
        // A device and its keys speak for themselves from where they stand ([`JournalIndex`]).
        if position < u64::MAX
            && let Some(entry) = self.set.entries().last()
            && matches!(
                entry.kind,
                DeviceSetEntryKind::Removal(_) | DeviceSetEntryKind::RecoveryKeyRotation { .. }
            )
        {
            let place = (entry.position, position);
            self.set.journaled([place]);
        }
    }

    fn checked(
        &mut self,
        change: &DeviceSetChange,
        follows: Option<&Signed<DeviceCertificate>>,
    ) -> Tried {
        let entries = self.set.entries().len();
        let tried = self.tried(change, follows);
        if matches!(tried, Tried::Counts) {
            // The removal of a device that is not there yet is no entry of the set until it is.
            if self.set.entries().len() > entries {
                self.took(self.position);
            }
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
        if self.facts.room_with(change, self.listed).is_err() {
            return Tried::Never;
        }
        match change {
            DeviceSetChange::Admitted {
                proof,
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
                        Some(held) if !held.is_active() => return Tried::Never,
                        Some(held) if held.current_key() != *signer => {
                            return self.key_awaited(by, *signer);
                        }
                        Some(_) => {}
                    }
                }
                let recovered = matches!(device.admitted_by, Admitter::RecoverySigner(_));
                if recovered && self.contradicted
                    || (self.set)
                        .admit_certificate(certificate.clone(), signer, proof, self.now)
                        .is_err()
                {
                    return Tried::Never;
                }
                self.facts.chain.push(ChainEntry {
                    proof: proof.clone(),
                    certificate: certificate.clone(),
                    signer: *signer,
                });
                self.came.push(Awaits::Device(device.device));
                self.has_key(device.device, device.device_key);
            }
            DeviceSetChange::Removed { removal, signer } => {
                let device = removal.statement.device;
                let there = self.set.device(device).map(|device| device.is_active());
                if there == Some(false) || self.set.removed_ahead(device) {
                    return Tried::Never;
                }
                if self.set.active_with(signer).is_none() {
                    return Tried::Awaits(Awaits::Key(*signer));
                }
                let mut held = DeviceRemoval {
                    after_certificates,
                    removal: removal.clone(),
                    signer: *signer,
                    signed_after: None,
                };
                if there.is_some() {
                    if self.set.remove(removal.clone(), signer).is_err() {
                        return Tried::Never;
                    }
                    self.facts.removals.push(held);
                } else {
                    if self.set.remove_later(removal.clone(), signer).is_err() {
                        return Tried::Never;
                    }
                    held.signed_after = Some(after_certificates);
                    self.ahead.insert(device, (self.position, held));
                }
            }
            DeviceSetChange::RecoveryRotated {
                rotation,
                device_signature,
                signer,
            } => {
                if !self.set.code_may_follow(&rotation.statement) {
                    return Tried::Never;
                }
                if let Some(why) = self.code_awaited(&rotation.statement) {
                    return why;
                }
                if self.set.active_with(signer).is_none() {
                    return Tried::Awaits(Awaits::Key(*signer));
                }
                let changed =
                    (self.set).rotate_recovery_key(rotation.clone(), *device_signature, signer);
                if changed.is_err() {
                    return Tried::Never;
                }
                if rotation.statement.controllers.is_some() || rotation.statement.role.is_some() {
                    self.restored = self.position;
                }
                self.facts.recovery_changes.push(RecoveryChange {
                    after_certificates,
                    signer: *signer,
                    rotation: rotation.clone(),
                    device_signature: *device_signature,
                });
                self.came.push(Awaits::Code(rotation.statement.new_key));
            }
            DeviceSetChange::KeyRotated { rotation, .. } => {
                let Some(device) = self.set.device(rotation.device) else {
                    return Tried::Awaits(Awaits::Device(rotation.device));
                };
                let active = device.is_active();
                let last = (self.of_removed.get(&rotation.device))
                    .map_or(device.current_key(), |keys| keys.last);
                if last != rotation.old_key {
                    return self.key_awaited(rotation.device, rotation.old_key);
                }
                let place = follows.and_then(|follows| self.place(rotation, follows));
                let checks = if active {
                    self.set.apply_device_key_rotation(rotation.clone()).is_ok()
                } else {
                    check_of_removed(&mut self.set, &mut self.of_removed, rotation).is_ok()
                };
                if !checks {
                    return Tried::Never;
                }
                self.facts.rotations.push(KeyRotationRecord {
                    after_certificates: place.unwrap_or(after_certificates),
                    rotation: rotation.clone(),
                });
                if active {
                    self.has_key(rotation.device, rotation.new_key);
                } else {
                    let key = Awaits::KeyOf(rotation.device, rotation.new_key);
                    self.came.push(key);
                }
            }
            DeviceSetChange::RecoveryBound { .. } => return Tried::Never,
        }
        Tried::Counts
    }

    /// The active `device` has `key` now.
    fn has_key(&mut self, device: DeviceId, key: VerifyingKey) {
        (self.came).extend([Awaits::Key(key), Awaits::KeyOf(device, key)]);
        if self.set.recovered_through(device).is_none() {
            self.came.push(Awaits::OwnKey(key));
        }
    }

    /// What `device`, which does not have `key` now, signed with it: it may get it, but never again.
    fn key_awaited(&self, device: DeviceId, key: VerifyingKey) -> Tried {
        if self.set.device_with(&key).is_some() {
            return Tried::Never;
        }
        Tried::Awaits(Awaits::KeyOf(device, key))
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
                (facts
                    .removals
                    .iter()
                    .chain(self.ahead.values().map(|(_, removal)| removal)))
                .filter(|held| held.signed_after.unwrap_or(held.after_certificates) > place)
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
