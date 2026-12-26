//! The order of the changes that a principal's device set went through after the same certificate.
//!
//! A history has three lists of changes: removals, changes of the recovery code and new device keys.
//! Each is in the order of the identity journal, and each change names the certificate it follows.
//! Nothing says how the three lists go together between two certificates. The dates do not either: a
//! stolen device that dates its new key after its own removal could undo the removal with it. What
//! decides is who signed a change and with which key:
//!
//! - A removal and a change of the code need a device that is there, with the key it has then. So they
//!   precede the removal of that device and its next key.
//! - A new key of a device that was removed changes nothing and stands against nothing. It is checked
//!   all the same, because it counts again where that removal turns out to count for nothing.
//!
//! Every order that keeps to this leads to the same devices, keys and code.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use rtk_crypto::VerifyingKey;
use rtk_identity::{DeviceKeyRotation, DeviceSet};
use rtk_types::{DeviceId, Outcome, Timestamp};

use crate::Result;
use crate::facts::{DeviceRemoval, KeyRotationRecord, PrincipalFacts, RecoveryChange};

/// The keys of each removed device that had a new one after its removal.
pub(crate) type KeysOfRemoved = BTreeMap<DeviceId, OfRemoved>;

/// The keys that a removed device had after its removal.
#[derive(Clone)]
pub(crate) struct OfRemoved {
    /// The last one, and its date.
    pub(crate) last: VerifyingKey,
    since: Timestamp,
    all: HashSet<VerifyingKey>,
}

/// What follows one certificate of a history, each list in its order.
#[derive(Default)]
pub(crate) struct Changes<'a> {
    pub(crate) removals: VecDeque<&'a DeviceRemoval>,
    pub(crate) codes: VecDeque<&'a RecoveryChange>,
    pub(crate) keys: Vec<&'a DeviceKeyRotation>,
}

/// The changes of a history by the certificate they follow, counted from 1.
pub(crate) struct ByCertificate<'a>(HashMap<usize, Changes<'a>>);

impl<'a> ByCertificate<'a> {
    /// Those of `facts`.
    pub(crate) fn of(facts: &'a PrincipalFacts) -> Self {
        Self::among(&facts.removals, &facts.recovery_changes, &facts.rotations)
    }

    /// Those of `facts` that `held` has too, and those that are new.
    pub(crate) fn since(facts: &'a PrincipalFacts, held: Option<&PrincipalFacts>) -> [Self; 2] {
        let [removals, codes, keys] = held.map_or([0; 3], |held| {
            [
                held.removals.len().min(facts.removals.len()),
                held.recovery_changes
                    .len()
                    .min(facts.recovery_changes.len()),
                held.rotations.len().min(facts.rotations.len()),
            ]
        });
        let removals = facts.removals.split_at(removals);
        let codes = facts.recovery_changes.split_at(codes);
        let keys = facts.rotations.split_at(keys);
        [
            Self::among(removals.0, codes.0, keys.0),
            Self::among(removals.1, codes.1, keys.1),
        ]
    }

    fn among(
        removals: &'a [DeviceRemoval],
        codes: &'a [RecoveryChange],
        keys: &'a [KeyRotationRecord],
    ) -> Self {
        let mut by: HashMap<usize, Changes<'a>> = HashMap::new();
        for held in removals {
            let after = by.entry(held.after_certificates).or_default();
            after.removals.push_back(held);
        }
        for held in codes {
            let after = by.entry(held.after_certificates).or_default();
            after.codes.push_back(held);
        }
        for held in keys {
            let after = by.entry(held.after_certificates).or_default();
            after.keys.push(&held.rotation);
        }
        Self(by)
    }

    /// Those that follow the certificate at `position`.
    pub(crate) fn after(&self, position: usize) -> Option<&Changes<'a>> {
        self.0.get(&position)
    }

    /// Apply those that follow the certificate at `position` to `set`.
    pub(crate) fn apply(
        &mut self,
        position: usize,
        set: &mut DeviceSet,
        of_removed: &mut KeysOfRemoved,
    ) -> Result<()> {
        (self.0.remove(&position)).map_or(Ok(()), |changes| changes.apply(set, of_removed))
    }
}

impl Changes<'_> {
    fn apply(mut self, set: &mut DeviceSet, of_removed: &mut KeysOfRemoved) -> Result<()> {
        // How many changes each key signed that are not applied yet.
        let mut signed: HashMap<VerifyingKey, usize> = HashMap::new();
        let removals = self.removals.iter().map(|change| change.signer);
        for signer in removals.chain(self.codes.iter().map(|change| change.signer)) {
            *signed.entry(signer).or_default() += 1;
        }
        let mut follow: HashMap<VerifyingKey, Vec<usize>> = HashMap::new();
        for (index, rotation) in self.keys.iter().enumerate() {
            follow.entry(rotation.old_key).or_default().push(index);
        }
        // The new keys that may be next, by their place in the list.
        let mut next: BTreeSet<usize> = (0..self.keys.len()).collect();
        let mut applied = vec![false; self.keys.len()];
        loop {
            // A key that is there from now on, or that signed one change less.
            let key = if let Some(change) =
                (self.codes).pop_front_if(|change| set.active_with(&change.signer).is_some())
            {
                let rotation = change.rotation.clone();
                set.rotate_recovery_key(rotation, change.device_signature, &change.signer)?;
                signed.entry(change.signer).and_modify(|left| *left -= 1);
                change.signer
            } else if let Some(index) = self.next_key(&mut next, &signed, set) {
                set.apply_device_key_rotation(self.keys[index].clone())?;
                applied[index] = true;
                self.keys[index].new_key
            } else if let Some(change) = self.removals.pop_front() {
                set.remove(change.removal.clone(), &change.signer)?;
                signed.entry(change.signer).and_modify(|left| *left -= 1);
                change.signer
            } else {
                break;
            };
            next.extend(
                follow
                    .get(&key)
                    .into_iter()
                    .flatten()
                    .filter(|index| !applied[**index]),
            );
        }
        if !self.codes.is_empty() {
            return Err(Outcome::NotAdmitted.into());
        }
        let left = self
            .keys
            .iter()
            .zip(applied)
            .filter(|(_, applied)| !applied);
        for (rotation, _) in left {
            check_of_removed(set, of_removed, rotation)?;
        }
        Ok(())
    }

    /// The first new key of a device that is there, once nothing is left that its key before signed.
    /// What is not in `next` waits for another change.
    fn next_key(
        &self,
        next: &mut BTreeSet<usize>,
        signed: &HashMap<VerifyingKey, usize>,
        set: &DeviceSet,
    ) -> Option<usize> {
        while let Some(index) = next.pop_first() {
            let rotation = self.keys[index];
            let there = set.device(rotation.device).is_some_and(|device| {
                device.is_active() && device.current_key() == rotation.old_key
            });
            if there && signed.get(&rotation.old_key).is_none_or(|left| *left == 0) {
                return Some(index);
            }
        }
        None
    }
}

/// Whether `rotation` gives a removed device a new key as it could have before: signed with the last
/// key of that device, dated after it, and to a key that the device never had.
pub(crate) fn check_of_removed(
    set: &DeviceSet,
    of_removed: &mut KeysOfRemoved,
    rotation: &DeviceKeyRotation,
) -> Result<()> {
    let device = set
        .device(rotation.device)
        .filter(|device| !device.is_active())
        .ok_or(Outcome::NotAdmitted)?;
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
        return Err(Outcome::NotAdmitted.into());
    }
    rotation.verify()?;
    keys.last = rotation.new_key;
    keys.since = rotation.rotated_at;
    keys.all.insert(rotation.new_key);
    Ok(())
}
