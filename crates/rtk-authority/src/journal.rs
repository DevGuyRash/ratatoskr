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
mod trace;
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
pub use trace::{MACHINE as CONTROLLER_MACHINE, replay as replay_controllers};

/// The changes of a principal's device set that its journal holds, beside the certificates in its
/// [`PrincipalRecord`]: what an authority needs to build the set again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceHistory {
    /// First eligible journal evidence, independent of the registration and the current signer.
    pub journal_binding: Option<Signed<rtk_identity::RecoveryBinding>>,
    /// The independent signer the authority started with, even across ordinary rotations.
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
    /// The reveals one controller key signed and nobody objected to in time (§12.9).
    pub settled: Vec<rtk_identity::SettledReveal>,
}

/// A device set under construction, in the order of a journal.
struct Walk {
    set: DeviceSet,
    devices: Vec<Signed<DeviceCertificate>>,
    proofs: std::collections::BTreeMap<DeviceId, rtk_identity::DeviceProof>,
    recoveries: Vec<crate::Recovery>,
    changes: Vec<PlacedChange>,
}

impl crate::Recovery {
    /// The statement to journal after admitting this device, also on retry.
    pub fn notice(&self) -> Option<IdentityRecord> {
        Some(IdentityRecord::Recovery {
            announcement: self.announcement.clone()?,
            authority: None,
            certificate: Some(self.certificate.clone()),
            controllers: self.controllers.clone(),
            code: Some(rtk_identity::SpentCode {
                signer: self.signer,
                rotation: self.rotation.clone(),
                device_signature: self.device_signature,
            }),
        })
    }
}

/// Apply the same journal order as a member. The authority knows which recoveries it
/// actually granted and which device identifiers already belong to other people.
fn walk(
    initial: DeviceSet,
    record: &PrincipalRecord,
    entries: &[JournaledIdentity],
    others: &BTreeSet<u64>,
    root: &rtk_identity::OrgRoot,
    now: rtk_types::Timestamp,
) -> Result<Walk> {
    use rtk_identity::history::{ChainEntry, History};
    let mut linked = BTreeSet::new();
    let mut announced = BTreeSet::new();
    let mut journal: Vec<_> = entries
        .iter()
        .filter(|entry| match &entry.event {
            IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
                certificate,
                ..
            })) => {
                let device = certificate.statement.device;
                linked.insert(device);
                !others.contains(&entry.position)
                    && matches!(certificate.statement.admitted_by, Admitter::Device(_))
            }
            IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
                ..
            })) => !others.contains(&entry.position),
            IdentityEvent::Record(
                word @ IdentityRecord::Recovery {
                    certificate: Some(certificate),
                    code: Some(code),
                    ..
                },
            ) => {
                let own = record.recoveries.iter().any(|held| match held.notice() {
                    Some(notice) => &notice == word,
                    // A transfer supplies the signed admission and spend, but the
                    // announcement stays in the original journal.
                    None => {
                        &held.certificate == certificate
                            && held.signer == code.signer
                            && held.rotation == code.rotation
                            && held.device_signature == code.device_signature
                    }
                });
                if own {
                    announced.insert(certificate.statement.device);
                }
                own
            }
            _ => true,
        })
        .cloned()
        .collect();
    // A pending admission comes last. A code already changed by the journal cannot
    // let that device in, even when the broker did not return an answer.
    let mut position = entries.last().map_or(0, |entry| entry.position);
    for recovery in &record.recoveries {
        if !announced.contains(&recovery.certificate.statement.device) {
            position = position.checked_add(1).ok_or_else(denied)?;
            journal.push(JournaledIdentity {
                position,
                sequenced_at: now,
                event: IdentityEvent::Record(recovery.notice().ok_or_else(denied)?),
            });
        }
    }
    let first = record.enrollment.certificate.clone();
    let index = rtk_identity::JournalIndex::of(&journal);
    let base = ChainEntry {
        proof: rtk_identity::DeviceProof::Enrollment,
        signer: first.statement.device_key,
        certificate: first.clone(),
    };
    let mut contested = rtk_identity::ContestedDevices::default();
    let mut history = History::new(
        initial,
        base,
        record
            .enrollment
            .credential
            .statement
            .objection_windows
            .clone(),
        now,
        false,
        &index,
    )
    .follow(
        &journal,
        &mut contested,
        record
            .enrollment
            .credential
            .statement
            .controller_set
            .as_ref(),
        Some(root),
    )?;
    // A device linked directly at the authority may not have reached this journal yet.
    for certificate in &record.devices {
        let c = &certificate.statement;
        if history.set.device(c.device).is_none()
            && !linked.contains(&c.device)
            && let Admitter::Device(by) = c.admitted_by
            && let Some(signer) = history.set.device(by).map(|d| d.current_key())
        {
            let told = rtk_identity::history::Told {
                change: DeviceSetChange::Admitted {
                    proof: record.proofs.get(&c.device).ok_or_else(denied)?.clone(),
                    certificate: certificate.clone(),
                    signer,
                },
                follows: None,
            };
            history = history
                .go_on(
                    &journal,
                    journal.len(),
                    &BTreeSet::new(),
                    vec![told],
                    &mut contested,
                )?
                .0;
        }
    }
    let mut devices = vec![first];
    let mut proofs = std::collections::BTreeMap::new();
    let mut changes = Vec::new();
    let mut recoveries = Vec::new();
    let mut spent = None;
    for (_, change) in history.applied {
        match change {
            DeviceSetChange::Admitted {
                certificate, proof, ..
            } => {
                proofs.insert(certificate.statement.device, proof);
                if matches!(
                    certificate.statement.admitted_by,
                    Admitter::RecoverySigner(_)
                ) {
                    let held = record
                        .recoveries
                        .iter()
                        .find(|held| held.certificate == certificate)
                        .ok_or_else(denied)?;
                    spent = Some(&held.rotation);
                    recoveries.push(held.clone());
                }
                devices.push(certificate);
            }
            DeviceSetChange::RecoveryRotated { ref rotation, .. } if spent == Some(rotation) => {
                spent = None
            }
            // A device that never came.
            DeviceSetChange::Removed { ref removal, .. }
                if history.set.device(removal.statement.device).is_none() => {}
            change => changes.push(PlacedChange {
                after_certificates: devices.len(),
                change,
            }),
        }
    }
    Ok(Walk {
        set: history.set,
        devices,
        proofs,
        changes,
        recoveries,
    })
}

/// A service without an endpoint verifier still authenticates detached
/// two-way grants before it starts monitoring their keys (§4.11).
fn replay_grants(
    entries: &[JournaledIdentity],
    context: &IdentityContext<'_>,
    now: rtk_types::Timestamp,
) -> Result<rtk_identity::IdentityState> {
    use rtk_identity::{JournalPoint, StatementState};
    use rtk_proto::{BindingRole, ControllerStatementBody};
    let state = rtk_identity::replay_identity(entries, context, now)?;
    let mut bindings = Vec::new();
    for grant in &state.statements {
        let ControllerStatementBody::RoleBinding(role) = &grant.statement.statement.body else {
            continue;
        };
        if !matches!(grant.state, StatementState::Applied { .. })
            || !matches!(
                role.role,
                BindingRole::Controller | BindingRole::RecoverySigner
            )
        {
            continue;
        }
        let point = JournalPoint {
            position: grant.position,
            at: grant.sequenced_at,
        };
        let Some(set) = state
            .history
            .iter()
            .rev()
            .find(|version| version.point < point)
        else {
            continue;
        };
        for entry in entries
            .iter()
            .take_while(|entry| entry.position < grant.position)
        {
            if let IdentityEvent::Record(IdentityRecord::BindingEvidence {
                principal,
                statement,
                evidence,
            }) = &entry.event
                && *principal == context.owner
                && *statement == grant.digest
                && rtk_identity::RecoveryRoleUse::require_usable(
                    &grant.statement,
                    evidence,
                    &set.set,
                    context.initial_set,
                    context.root,
                )
                .is_ok()
                && let Ok(binding) = rtk_identity::RecoveryRoleUse::verified_grant(
                    &grant.statement,
                    evidence,
                    &set.set,
                    role.role,
                )
            {
                bindings.push(binding.effective_from(point));
                break;
            }
        }
    }
    if bindings.is_empty() {
        return Ok(state);
    }
    Ok(rtk_identity::replay_identity(
        entries,
        &IdentityContext {
            bindings: &bindings,
            ..*context
        },
        now,
    )?)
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
        self.follow_controllers(principal, entries, false, None, replay_grants)
            .await
    }

    /// Opt into controller decision replay before following any journals.
    pub fn trace_decisions(&self, sink: std::sync::Arc<dyn rtk_env::TraceSink>) -> bool {
        self.trace.set(sink).is_ok()
    }

    /// The deployment supplies the evidence and authenticator checks it shares with
    /// endpoints. The service owns the device history and the resulting KT update.
    pub async fn follow_journal_with(
        &self,
        principal: PrincipalId,
        entries: &[JournaledIdentity],
        replay: impl FnOnce(
            &[JournaledIdentity],
            &IdentityContext<'_>,
            rtk_types::Timestamp,
        ) -> Result<rtk_identity::IdentityState>,
    ) -> Result<Option<JournalStanding>> {
        self.follow_controllers(principal, entries, true, None, replay)
            .await
    }

    /// The deployment supplies the evidence and authenticator checks it shares with
    /// endpoints. The service owns the device history and the resulting KT update.
    pub async fn follow_journal_verified(
        &self,
        principal: PrincipalId,
        entries: &[JournaledIdentity],
        verifier: &(dyn rtk_identity::WebAuthnVerifier + Sync),
        replay: impl FnOnce(
            &[JournaledIdentity],
            &IdentityContext<'_>,
            rtk_types::Timestamp,
        ) -> Result<rtk_identity::IdentityState>,
    ) -> Result<Option<JournalStanding>> {
        self.follow_controllers(principal, entries, true, Some(verifier), replay)
            .await
    }

    async fn follow_controllers(
        &self,
        principal: PrincipalId,
        entries: &[JournaledIdentity],
        deployment: bool,
        verifier: Option<&(dyn rtk_identity::WebAuthnVerifier + Sync)>,
        replay: impl FnOnce(
            &[JournaledIdentity],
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
        let current = rtk_identity::recertified(entries, principal, |cert, time| {
            cert.key == self.configuration().authority.key && self.root.vouched(cert, time).is_ok()
        });
        let entries = current.as_ref();
        let history = self.device_history(principal).await?;
        // Never start the authority's chain from a journal assertion. A conflicting
        // or absent binding cannot displace the owner's registration.
        let first_code = history.first_code.or(held.first_recovery_key());
        let journal_binding =
            rtk_identity::history::first_binding(entries, &held.enrollment.certificate.statement)
                .and_then(|(_, binding, alone)| alone.then(|| binding.clone()));
        let sponsor = self.sponsor(&held).await?;
        let Some(initial) =
            crate::authority::initial_devices(&held, first_code, &self.root, sponsor.as_ref())?
        else {
            return Ok(None);
        };
        let now = self.clock.now();
        let windows = &held.enrollment.credential.statement.objection_windows;
        let others = self.devices_of_others(principal, entries).await?;
        let initial = initial.with_enrolled_controllers(&held.enrollment.credential.statement)?;
        let walked = walk(initial, &held, entries, &others, &self.root, now)?;
        let mut custody = rtk_identity::replay_custody(
            entries,
            principal,
            &walked.set,
            Some(&self.root),
            windows,
            now,
        )?;
        let managed: Option<ControllerSet> =
            self.db.read(key("org-controller-set", &principal)?).await?;
        let set = held.enrollment.credential.statement.controller_set.as_ref();
        let state = set
            .filter(|_| managed.is_none())
            .map(|initial_set| {
                use rtk_identity::WebAuthnVerifier;
                use rtk_identity::controller_trace::{Listening, encode};
                let verifier = verifier.map(|v| v as &dyn WebAuthnVerifier);
                let listening = self.trace.get().and(verifier).map(Listening::new);
                let context = trace::context(
                    &held,
                    &self.root,
                    &walked.set,
                    initial_set,
                    now,
                    listening
                        .as_ref()
                        .map(|v| v as &dyn WebAuthnVerifier)
                        .or(verifier),
                );
                let result = replay(entries, &context, now);
                if let Some(sink) = self.trace.get() {
                    let recorded = entries
                        .iter()
                        .map(JournaledIdentity::recorded)
                        .collect::<std::result::Result<Vec<_>, _>>();
                    if let (Ok(entries), Ok(decision)) = (recorded, encode(&result))
                        && let Ok(input) = rtk_codec::to_vec(&trace::Input {
                            record: held.clone(),
                            root: self.root.clone(),
                            code: first_code,
                            sponsor,
                            others,
                            entries,
                            deployment,
                            assertions: listening.map(Listening::heard),
                        })
                    {
                        sink.record(rtk_env::TraceRecord::new(
                            trace::MACHINE,
                            input,
                            decision,
                            now,
                        ));
                    } else {
                        rtk_env::log::note!(
                            Warn,
                            rtk_env::log::Step::Journal,
                            "could not record controller decision",
                            principal
                        );
                    }
                }
                result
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
        record.proofs = walked.proofs;
        record.recoveries = walked.recoveries;
        let next = DeviceHistory {
            first_code,
            journal_binding,
            changes: walked.changes,
            removed,
        };
        let active: BTreeSet<DeviceId> = walked
            .set
            .active_devices()
            .filter(|device| !record.revoked_devices.contains(device))
            .collect();
        let settled = state.as_ref().map_or_else(Vec::new, |state| {
            rtk_identity::SettledReveal::among(&state.statements, now)
        });
        let controllers = state
            .as_ref()
            .and_then(|state| state.controller_set.clone());

        let current = self.kt_entry(&held).await?;
        let mut entry = current.clone();
        if let Some(state) = state {
            self.follow_grants(&mut tx, &mut record, &mut entry, &state.bindings)
                .await?;
        }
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
        entry.set_deciding_devices(
            |device, set| {
                controllers.as_ref() == Some(set) && custody.decides(device, set, &active)
            },
            |device| custody.touch_separation(device) != rtk_types::ControllerSeparation::Cc3,
        );
        custody
            .custodians
            .retain(|_, stated| entry.custodian_keys.contains(&stated.certificate.statement));
        let standing = JournalStanding {
            record,
            entry,
            active,
            controllers,
            custody,
            settled,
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
        self.index_rotations(&mut tx, principal, &next).await?;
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

    /// Keep even the keys learned after removal, so direct admission and recovery
    /// consult the same ownership evidence as the journal.
    pub(crate) async fn index_rotations(
        &self,
        tx: &mut crate::persistence::Transaction,
        principal: PrincipalId,
        history: &DeviceHistory,
    ) -> Result<()> {
        for placed in &history.changes {
            if let DeviceSetChange::KeyRotated { rotation, .. } = &placed.change {
                let public = key("device-public-key", &rotation.new_key)?;
                match self.db.read::<PrincipalId>(public).await? {
                    Some(owner) if owner != principal => return Err(denied()),
                    Some(_) => {}
                    None => tx.changes.push(self.db.change(public, &principal).await?),
                }
            }
        }
        Ok(())
    }

    /// Exclude just the conflicting entry. A later change of that device may count.
    async fn devices_of_others(
        &self,
        principal: PrincipalId,
        entries: &[JournaledIdentity],
    ) -> Result<BTreeSet<u64>> {
        let mut others = BTreeSet::new();
        for entry in entries {
            let IdentityEvent::Record(IdentityRecord::DeviceSet(change)) = &entry.event else {
                continue;
            };
            let (device, public) = match change {
                DeviceSetChange::Admitted { certificate, .. } => {
                    let c = &certificate.statement;
                    (Some(c.device), c.device_key)
                }
                DeviceSetChange::KeyRotated { rotation, .. } => (None, rotation.new_key),
                _ => continue,
            };
            let id = device.map(|id| key("device", &id)).transpose()?;
            for owned in id.into_iter().chain([key("device-public-key", &public)?]) {
                let owner: Option<PrincipalId> = self.db.read(owned).await?;
                if owner.is_some_and(|owner| owner != principal) {
                    others.insert(entry.position);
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
