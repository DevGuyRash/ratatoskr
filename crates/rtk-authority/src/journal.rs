//! What the authority learns from its principals' identity journals (PRD §4.1, §4.3, §4.6, §4.7,
//! §12.9).
//!
//! A principal's devices link and remove one another, change the recovery code and move the
//! controllers by statements they journal at the broker, not here. The broker hands the journal
//! over, and the authority judges it as every member does, with the replay of `rtk-identity`: each
//! change counts only by its own signatures, at its place in the journal, and one that a contested
//! recovery brought counts for nothing. What comes out is what KT says of the principal, and where
//! the authority has to look for its controllers.
//!
//! A recovery is not learned here. Only this authority admits one
//! ([`Authority::recover_device`]), so one it did not admit itself is passed over.
use crate::{
    Authority, PrincipalRecord, Result,
    error::{denied, missing},
    persistence::key,
};
use rtk_crypto::{KeyStore, VerifyingKey};
use rtk_identity::{
    CustodyRecords, DeviceSet, DeviceSetChange, Expulsion, IdentityContext, IdentityEvent,
    IdentityRecord, JournaledIdentity,
};
use rtk_proto::{
    Admitter, AuthorityEvent, ControllerSet, DeviceCertificate, RevocationTarget, Signed,
};
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DeviceId, PrincipalId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The most devices a principal's record holds.
const DEVICES: usize = 256;

/// The changes of a principal's device set that its journal holds, beside the certificates in its
/// [`PrincipalRecord`]: what an authority needs to build the set again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceHistory {
    /// The recovery signer the set began with, where the [`PrincipalRecord`] no longer says it.
    pub first_code: Option<VerifyingKey>,
    /// Removals, key rotations and changes of the recovery code, in order.
    pub changes: Vec<PlacedChange>,
    /// The devices they removed.
    pub removed: BTreeSet<DeviceId>,
}

/// A change with its place among the certificates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacedChange {
    /// How many certificates come before it.
    pub after_certificates: usize,
    pub change: DeviceSetChange,
}

impl DeviceHistory {
    /// The key `device` signs with now, where it changed the one its certificate names.
    pub(crate) fn rotated_key(&self, device: DeviceId) -> Option<VerifyingKey> {
        self.changes
            .iter()
            .rev()
            .find_map(|placed| match &placed.change {
                DeviceSetChange::KeyRotated { rotation, .. } if rotation.device == device => {
                    Some(rotation.new_key)
                }
                _ => None,
            })
    }
}

/// What the authority says of a principal once it read its journal.
#[derive(Clone, Debug)]
pub struct JournalStanding {
    pub record: PrincipalRecord,
    /// What KT says of it.
    pub entry: rtk_kt::KtEntry,
    /// Its devices that nobody removed.
    pub active: BTreeSet<DeviceId>,
    /// The controllers in force. `None` where the org manages them, where the principal has none, and
    /// where its journal cannot be judged here.
    pub controllers: Option<ControllerSet>,
    /// Where they are, as the devices state it, and the custodians of theirs that KT carries.
    pub custody: CustodyRecords,
}

/// A device set under construction, in the order of a journal.
struct Walk {
    set: DeviceSet,
    devices: Vec<Signed<DeviceCertificate>>,
    recoveries: Vec<crate::Recovery>,
    changes: Vec<PlacedChange>,
    waiting: std::collections::HashMap<VerifyingKey, Vec<DeviceSetChange>>,
}
impl Walk {
    fn holds(&self, device: DeviceId) -> bool {
        self.set.device(device).is_some()
    }
    /// Replay by signing key (§4.5). A statement received before the journal
    /// supplies its signer waits for that key. Drain in journal order, including
    /// successive rotations, without recursion or retrying unrelated entries.
    fn in_key_order(&mut self, change: &DeviceSetChange) {
        let mut ready = std::collections::VecDeque::from([change.clone()]);
        while let Some(change) = ready.pop_front() {
            if change.principal() != self.set.principal() {
                continue;
            }
            let (needs, supplies) = match &change {
                DeviceSetChange::KeyRotated { rotation, .. } => {
                    (rotation.old_key, Some(rotation.new_key))
                }
                DeviceSetChange::Admitted {
                    certificate,
                    signer,
                } => (*signer, Some(certificate.statement.device_key)),
                DeviceSetChange::Removed { signer, .. }
                | DeviceSetChange::RecoveryRotated { signer, .. } => (*signer, None),
                DeviceSetChange::RecoveryBound { .. } => continue,
            };
            if !self.set.active_device_keys().any(|key| key == needs) {
                self.waiting.entry(needs).or_default().push(change);
                continue;
            }
            let before = (self.devices.len(), self.changes.len());
            self.apply(&change);
            if before != (self.devices.len(), self.changes.len())
                && let Some(key) = supplies
                && let Some(waiting) = self.waiting.remove(&key)
            {
                ready.extend(waiting);
            }
        }
    }
    /// Apply a change if it checks; one that does not says nothing.
    fn apply(&mut self, change: &DeviceSetChange) {
        let applied = match change {
            DeviceSetChange::Admitted {
                certificate,
                signer,
            } => {
                let at = certificate.statement.issued_at;
                // Whom a recovery code admitted comes in with its recovery alone.
                if matches!(certificate.statement.admitted_by, Admitter::Device(_))
                    && self.devices.len() < DEVICES
                    && self
                        .set
                        .admit_certificate(certificate.clone(), signer, at)
                        .is_ok()
                {
                    self.devices.push(certificate.clone());
                }
                return;
            }
            DeviceSetChange::Removed { removal, signer } => {
                self.set.remove(removal.clone(), signer)
            }
            DeviceSetChange::KeyRotated { rotation, .. } => {
                self.set.apply_device_key_rotation(rotation.clone())
            }
            DeviceSetChange::RecoveryRotated {
                rotation,
                device_signature,
                signer,
            } => self
                .set
                .rotate_recovery_key(rotation.clone(), *device_signature, signer),
            // The set began with the first code: the first device registers it here itself
            // ([`Authority::bind_recovery_signer`]) before it journals it.
            DeviceSetChange::RecoveryBound { .. } => return,
        };
        if applied.is_ok() {
            self.changes.push(PlacedChange {
                after_certificates: self.devices.len(),
                change: change.clone(),
            });
        }
    }
    /// Take in a recovery this authority admitted. One by a code that the journal had replaced before
    /// counts for no member (§4.6), and so for nothing here.
    fn recovered(&mut self, held: &crate::Recovery) {
        let certificate = &held.certificate;
        let mut set = self.set.clone();
        let admitted = set
            .admit_certificate(
                certificate.clone(),
                &held.signer,
                certificate.statement.issued_at,
            )
            .and_then(|_| {
                set.rotate_recovery_key(
                    held.rotation.clone(),
                    held.device_signature,
                    &certificate.statement.device_key,
                )
            });
        if admitted.is_ok() {
            self.set = set;
            self.devices.push(certificate.clone());
            self.recoveries.push(held.clone());
            if let Some(waiting) = self.waiting.remove(&certificate.statement.device_key) {
                for change in &waiting {
                    self.in_key_order(change);
                }
            }
        }
    }
}

/// The device set of `record` as `entries` leave it, without those at the places in `void` and
/// without the devices in `others`, which belong to somebody else.
fn walk(
    initial: DeviceSet,
    record: &PrincipalRecord,
    entries: &[JournaledIdentity],
    void: &BTreeSet<u64>,
    others: &BTreeSet<DeviceId>,
) -> Walk {
    let mut walk = Walk {
        set: initial,
        devices: vec![record.enrollment.certificate.clone()],
        recoveries: Vec::new(),
        changes: Vec::new(),
        waiting: Default::default(),
    };
    let mut linked = BTreeSet::new();
    for entry in entries {
        let IdentityEvent::Record(journaled) = &entry.event else {
            continue;
        };
        match journaled {
            IdentityRecord::DeviceSet(change) => {
                if let DeviceSetChange::Admitted { certificate, .. } = change {
                    let device = certificate.statement.device;
                    linked.insert(device);
                    if others.contains(&device) {
                        continue;
                    }
                }
                if !void.contains(&entry.position) {
                    walk.in_key_order(change);
                }
            }
            IdentityRecord::Settlement(settlement) => {
                // Only both signatures together count, against the code in force at its place.
                if walk
                    .set
                    .recovery_key()
                    .is_some_and(|code| settlement.check(&walk.set, &code).is_ok())
                {
                    for change in &settlement.changes() {
                        walk.in_key_order(change);
                    }
                }
            }
            IdentityRecord::Recovery {
                certificate: Some(certificate),
                code: Some(code),
                ..
            } => {
                let own = record.recoveries.iter().find(|held| {
                    held.certificate == *certificate && held.rotation == code.rotation
                });
                if let Some(own) = own
                    && !walk.holds(certificate.statement.device)
                {
                    walk.recovered(own);
                }
            }
            _ => {}
        }
    }
    // What this authority admitted and the journal does not say yet.
    for held in &record.recoveries {
        if !walk.holds(held.certificate.statement.device) {
            walk.recovered(held);
        }
    }
    for certificate in &record.devices {
        let c = &certificate.statement;
        if !walk.holds(c.device)
            && !linked.contains(&c.device)
            && let Admitter::Device(admitter) = c.admitted_by
            && let Some(signer) = walk.set.device(admitter).map(|held| held.current_key())
        {
            walk.in_key_order(&DeviceSetChange::Admitted {
                certificate: certificate.clone(),
                signer,
            });
        }
    }
    walk
}

impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    /// What this authority learned from `principal`'s journal about its device set.
    pub async fn device_history(&self, principal: PrincipalId) -> Result<DeviceHistory> {
        Ok(self
            .db
            .read(key("device-history", &principal)?)
            .await?
            .unwrap_or_default())
    }

    /// Hold `principal` to its whole identity journal, `entries`: record the devices it links and
    /// removes and the recovery code it puts in force, publish them in KT, and say where its
    /// controllers are. `None` for one enrolled so long ago that its device set cannot be built.
    pub async fn follow_journal(
        &self,
        principal: PrincipalId,
        entries: &[JournaledIdentity],
    ) -> Result<Option<JournalStanding>> {
        self.follow_journal_with(principal, entries, |context, now| {
            rtk_identity::replay_identity(entries, context, now).map_err(Into::into)
        })
        .await
    }

    /// The deployment supplies the evidence and authenticator checks it shares with
    /// endpoints. The service owns the device history and the resulting KT update.
    pub async fn follow_journal_with(
        &self,
        principal: PrincipalId,
        entries: &[JournaledIdentity],
        replay: impl FnOnce(
            &IdentityContext<'_>,
            rtk_types::Timestamp,
        ) -> Result<rtk_identity::IdentityState>,
    ) -> Result<Option<JournalStanding>> {
        let mut tx = self.begin_kt().await?;
        let pk = key("principal", &principal)?;
        let held: PrincipalRecord = self.db.read(pk).await?.ok_or_else(missing)?;
        if held.revoked {
            return Err(missing());
        }
        let history = self.device_history(principal).await?;
        let first_code = history.first_code.or(held.first_recovery_key());
        let Some(initial) = self.initial_set(&held, first_code).await? else {
            return Ok(None);
        };
        // The broker dates an entry after the one before it, and may be a little ahead.
        let now = entries.last().map_or(self.clock.now(), |last| {
            last.sequenced_at.max(self.clock.now())
        });
        let window = rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW;
        let others = self.devices_of_others(principal, entries).await?;
        let mut walked = walk(initial.clone(), &held, entries, &BTreeSet::new(), &others);
        let void = rtk_identity::void_changes(
            entries,
            principal,
            &walked.set,
            Some(&self.root),
            window,
            now,
        )?;
        if !void.is_empty() {
            walked = walk(initial, &held, entries, &void, &others);
        }
        let mut custody = rtk_identity::replay_custody(
            entries,
            principal,
            &walked.set,
            Some(&self.root),
            window,
            now,
        )?;
        let managed: Option<ControllerSet> =
            self.db.read(key("org-controller-set", &principal)?).await?;
        let set = held.enrollment.credential.statement.controller_set.as_ref();
        let state = set
            .filter(|_| managed.is_none())
            .map(|initial_set| {
                let context = IdentityContext {
                    owner: principal,
                    initial_set,
                    device_set: &walked.set,
                    root: Some(&self.root),
                    bindings: &[],
                    kt_head_at: now,
                    kt_max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
                    window,
                    suspect: &[],
                    recorded: &[],
                    verifier: None,
                };
                replay(&context, now)
            })
            .transpose()?;

        let mut record = held.clone();
        // A code that the controllers in force ended admits nobody any more.
        record.recovery_key = walked.set.recovery_key().filter(|code| {
            state
                .as_ref()
                .is_none_or(|state| !state.void_codes.contains(code))
        });
        let removed: BTreeSet<DeviceId> = walked
            .devices
            .iter()
            .map(|certificate| certificate.statement.device)
            .filter(|device| {
                walked
                    .set
                    .device(*device)
                    .is_some_and(|held| !held.is_active())
            })
            .collect();
        record.revoked_devices = record
            .revoked_devices
            .iter()
            .filter(|device| !history.removed.contains(device))
            .chain(&removed)
            .copied()
            .collect();
        record.devices = walked.devices;
        record.recoveries = walked.recoveries;
        let next = DeviceHistory {
            first_code: first_code.filter(|_| record.first_recovery_key() != first_code),
            changes: walked.changes,
            removed,
        };
        let active: BTreeSet<DeviceId> = walked
            .set
            .active_devices()
            .filter(|device| !record.revoked_devices.contains(device))
            .collect();
        let controllers = state.and_then(|state| state.controller_set);

        let current = self.kt_entry(&held).await?;
        let mut entry = current.clone();
        entry.devices = record
            .devices
            .iter()
            .filter(|certificate| active.contains(&certificate.statement.device))
            .filter_map(|certificate| walked.set.device(certificate.statement.device))
            .map(rtk_identity::Device::current_certificate)
            .collect();
        entry
            .custodian_keys
            .retain(|custodian| active.contains(&custodian.device));
        if let Some(set) = &controllers {
            entry.controller_set = Some(set.clone());
        }
        entry.set_deciding_devices(|device, set| {
            controllers.as_ref() == Some(set) && custody.decides(device, set, &active)
        });
        custody
            .custodians
            .retain(|_, stated| entry.custodian_keys.contains(&stated.certificate.statement));
        let standing = JournalStanding {
            record,
            entry,
            active,
            controllers,
            custody,
        };
        if standing.record == held && next == history && standing.entry == current {
            return Ok(Some(standing));
        }
        for certificate in &standing.record.devices {
            let c = &certificate.statement;
            if held.devices.contains(certificate) {
                continue;
            }
            let public = key("device-public-key", &c.device_key)?;
            for owned in [key("device", &c.device)?, public] {
                tx.changes.push(self.db.change(owned, &principal).await?);
            }
            tx.notifications
                .push(crate::AuthorityNotification::DeviceAdded(Box::new(
                    certificate.clone(),
                )));
        }
        tx.changes.push(self.db.change(pk, &standing.record).await?);
        tx.changes.push(
            self.db
                .change(key("device-history", &principal)?, &next)
                .await?,
        );
        if standing.entry != current {
            self.stage_kt(
                &mut tx,
                vec![(
                    rtk_kt::LookupIdentifier::Principal(principal),
                    standing.entry.clone(),
                )],
            )
            .await?;
        }
        self.commit_kt(tx).await?;
        Ok(Some(standing))
    }

    /// The devices that `entries` link to `principal` though they, or their keys, are another's.
    async fn devices_of_others(
        &self,
        principal: PrincipalId,
        entries: &[JournaledIdentity],
    ) -> Result<BTreeSet<DeviceId>> {
        let mut others = BTreeSet::new();
        for entry in entries {
            let IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
                certificate,
                ..
            })) = &entry.event
            else {
                continue;
            };
            let c = &certificate.statement;
            let public = key("device-public-key", &c.device_key)?;
            for owned in [key("device", &c.device)?, public] {
                let owner: Option<PrincipalId> = self.db.read(owned).await?;
                if owner.is_some_and(|owner| owner != principal) {
                    others.insert(c.device);
                }
            }
        }
        Ok(others)
    }

    /// Whom this authority revoked since `from`, a position of its own journal, and where to go on.
    pub async fn revoked_since(&self, from: u64) -> Result<(u64, Vec<PrincipalId>)> {
        let page = self.db.notifications(from, 128).await?;
        let principals = page
            .events
            .into_iter()
            .filter_map(|(_, event)| match event {
                AuthorityEvent::Revocation {
                    target:
                        RevocationTarget::Principal(principal)
                        | RevocationTarget::Device { principal, .. },
                    ..
                } => Some(principal),
                _ => None,
            })
            .collect();
        Ok((page.next_cursor, principals))
    }

    /// The signed word on which the members of its spaces remove a principal this authority revoked
    /// (§4.7). It is signed once and kept, so that it is one entry of the principal's journal however
    /// often it is asked for.
    pub async fn expulsion(&self, principal: PrincipalId) -> Result<IdentityRecord> {
        self.expulsion_of(principal, None).await
    }

    /// One stable word per scope, including a device that only this service removed.
    pub async fn expulsion_of(
        &self,
        principal: PrincipalId,
        device: Option<DeviceId>,
    ) -> Result<IdentityRecord> {
        let kept = match device {
            Some(device) => key("device-expulsion", &(principal, device))?,
            None => key("expulsion", &principal)?,
        };
        if let Some(word) = self.db.read(kept).await? {
            return Ok(word);
        }
        let record = self.principal(principal).await?;
        if !device.map_or(record.revoked, |device| {
            record.revoked_devices.contains(&device)
        }) {
            return Err(denied());
        }
        let word = IdentityRecord::Expulsion {
            expulsion: self
                .sign(Expulsion {
                    device,
                    principal,
                    org: self.config.org,
                    at: self.clock.now(),
                })
                .await?,
            authority: self.config.authority.clone(),
        };
        let mut tx = self.begin_write().await?;
        // Somebody else may have asked meanwhile.
        if let Some(word) = self.db.read(kept).await? {
            return Ok(word);
        }
        tx.changes.push(self.db.change(kept, &word).await?);
        self.db.commit(tx).await?;
        Ok(word)
    }
}
