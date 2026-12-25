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

use std::collections::{BTreeMap, VecDeque};

use rtk_crypto::VerifyingKey;
use rtk_identity::{DeviceKeyRotation, DeviceSet};
use rtk_types::{DeviceId, Outcome};

use crate::Result;
use crate::facts::{DeviceRemoval, PrincipalFacts, RecoveryChange};

/// The last key of each removed device that had a new one after its removal.
pub(crate) type KeysOfRemoved = BTreeMap<DeviceId, VerifyingKey>;

struct Changes<'a> {
    removals: VecDeque<&'a DeviceRemoval>,
    codes: VecDeque<&'a RecoveryChange>,
    keys: Vec<&'a DeviceKeyRotation>,
}

/// Apply to `set` every change in `facts` that follows the certificate at `position`, counted from 1.
/// What `held` has too came before what is new.
pub(crate) fn apply(
    facts: &PrincipalFacts,
    held: Option<&PrincipalFacts>,
    position: usize,
    set: &mut DeviceSet,
    of_removed: &mut KeysOfRemoved,
) -> Result<()> {
    let [removals, codes, keys] = held.map_or([0; 3], |held| {
        [
            held.removals.len(),
            held.recovery_changes.len(),
            held.rotations.len(),
        ]
    });
    for new in [false, true] {
        let changes = Changes {
            removals: (facts.removals.iter().enumerate())
                .filter(|(at, held)| {
                    held.after_certificates == position && (*at >= removals) == new
                })
                .map(|(_, held)| held)
                .collect(),
            codes: (facts.recovery_changes.iter().enumerate())
                .filter(|(at, held)| held.after_certificates == position && (*at >= codes) == new)
                .map(|(_, held)| held)
                .collect(),
            keys: (facts.rotations.iter().enumerate())
                .filter(|(at, held)| held.after_certificates == position && (*at >= keys) == new)
                .map(|(_, held)| &held.rotation)
                .collect(),
        };
        changes.apply(facts, set, of_removed)?;
    }
    Ok(())
}

impl Changes<'_> {
    fn apply(
        mut self,
        facts: &PrincipalFacts,
        set: &mut DeviceSet,
        of_removed: &mut KeysOfRemoved,
    ) -> Result<()> {
        loop {
            if let Some(change) = self
                .codes
                .pop_front_if(|change| set.active_device_keys().any(|key| key == change.signer))
            {
                set.rotate_recovery_key(
                    change.rotation.clone(),
                    change.device_signature,
                    &change.signer,
                )?;
            } else if let Some(index) = self.next_key(set) {
                set.apply_device_key_rotation(self.keys.remove(index).clone())?;
            } else if let Some(change) = self.removals.pop_front() {
                set.remove(change.removal.clone(), &change.signer)?;
            } else {
                break;
            }
        }
        if !self.codes.is_empty() {
            return Err(Outcome::NotAdmitted.into());
        }
        for rotation in self.keys {
            check_of_removed(facts, set, of_removed, rotation)?;
        }
        Ok(())
    }

    /// The first new key of a device that is there, once nothing is left that its key before signed.
    fn next_key(&self, set: &DeviceSet) -> Option<usize> {
        self.keys.iter().position(|rotation| {
            let signed = |signer: &VerifyingKey| *signer == rotation.old_key;
            set.device(rotation.device).is_some_and(|device| {
                device.is_active() && device.current_key() == rotation.old_key
            }) && !self.removals.iter().any(|change| signed(&change.signer))
                && !self.codes.iter().any(|change| signed(&change.signer))
        })
    }
}

/// Whether `rotation` gives a removed device a new key as it could have before: signed with the last
/// key of that device, dated after it, and to a key that the device never had.
pub(crate) fn check_of_removed(
    facts: &PrincipalFacts,
    set: &DeviceSet,
    of_removed: &mut KeysOfRemoved,
    rotation: &DeviceKeyRotation,
) -> Result<()> {
    rotation.verify()?;
    let device = set
        .device(rotation.device)
        .filter(|device| !device.is_active())
        .ok_or(Outcome::NotAdmitted)?;
    let last = of_removed
        .get(&rotation.device)
        .copied()
        .unwrap_or_else(|| device.current_key());
    let since = facts
        .rotations
        .iter()
        .map(|held| &held.rotation)
        .find(|held| held.device == rotation.device && held.new_key == last)
        .map_or(device.certificate().issued_at, |held| held.rotated_at);
    let had = facts
        .keys_of(rotation.device)
        .filter(|key| **key == rotation.new_key)
        .count();
    if rotation.old_key != last || rotation.rotated_at <= since || had != 1 {
        return Err(Outcome::NotAdmitted.into());
    }
    of_removed.insert(rotation.device, rotation.new_key);
    Ok(())
}
