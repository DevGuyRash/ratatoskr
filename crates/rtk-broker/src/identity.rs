//! The principal identity journal and identity-authority KT publication (§4.1, §4.5, §4.6,
//! §7.6, §12.9, §19).
//!
//! A principal's devices submit its controller-set changes, one-key high-risk statements, every
//! veto of them and every recovery announcement here. Each is committed journal-first under the
//! principal's scope with this sequencer's time, and acknowledged with a broker-signed receipt
//! naming its position and time: an objection window starts at that time, never at a signer's
//! timestamp. The principal's devices read the journal back. The broker evaluates no window
//! and keeps no pending state: every device runs `rtk_identity::replay_identity` over the
//! journal it reads.
//!
//! The principal's org identity authority reads the journal too, and journals its own records
//! there (a re-issuance, the re-establishment of a contested controller set, its veto of a
//! one-key set's change), under an access its identity-authority key signs for that principal.
//! It alone announces a recovery by code (§4.6), also of its own principal: the broker cannot tell
//! an invented first code from the person's, and the authority holds the device set that can.
//!
//! The principal's identity events are broadcast to every space it belongs to (§4.6, §12.9),
//! also when it has no device left to broadcast them: a member of one of its spaces reads its
//! journal through that space, at the space's sequencer, whose roster must record both: the
//! reader with its own principal and admitted key, and a device of the principal. A member homed
//! at a peer reaches the sequencer through the federation link like any request for the space
//! (§18.1). When a peer homes the principal, the sequencer asks that peer, the one pinned for the
//! org the read names, for the page over the same link, with what admitted the principal's
//! devices to the space. Its audience-bound permission was authenticated by the home
//! broker before admission; the named sequencer signed its completion under the space fence.
//! A captured consent, unfinished invitation or receipt for another peer grants no access.
//! The receipt keeps the original certificate and home validation, so later device removal,
//! rotation and empty-primary home restoration do not change the admission's authentication.
//!
//! KT publications come from the principal's org identity authority: a KT entry signed by an
//! identity-authority key the pinned org root certifies, replacing exactly the entry it names
//! (compare-and-set) and reflecting the principal's identity journal through its head, so an
//! older publication, or one built before the latest journaled change, cannot roll a device,
//! binding or controller set back.

pub(crate) mod trace;

use rtk_identity::history::{Awaits, CodeHistory, Predecessor, Waiting};
use std::sync::Arc;

use rtk_proto::{AuthorityEvent, ControllerStatementBody, Scope, Signed};
use rtk_store::{
    AppendOutcome, ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable,
};
use rtk_types::{HasOutcome as _, Outcome};

use crate::context::{Caller, Shared};
use crate::error::{BrokerError, BrokerResult};
use crate::wire::{
    AuthorityAccess, IdentityLog, IdentityLogEntry, IdentityLogProgress, IdentityLogRead,
    IdentityReceipt, IdentitySequenced, IdentitySubmit, KtPublish, KtPublished, decode, encode,
};

/// The largest identity event the journal accepts. Statements, vetoes and announcements are a
/// few kilobytes; a controller set with external key material stays well within this.
const MAX_EVENT_BYTES: usize = 128 * 1024;

/// From this size on, a page of the journal takes no further entry. Its readers take no more than
/// [`rtk_proto::MAX_FRAME_LEN`], and a peer broker half of it: one that is larger would stop every one
/// of them there for good.
const PAGE_BYTES: usize = 512 * 1024;
/// Entries returned by one journal read.
const LOG_PAGE: usize = 128;
/// How far this broker's clock may have been set back for the journal's times to go on from the
/// last entry. A last entry later than that was dated by a clock that was wrong, and going on from
/// it would date everything until then in the future.
const SET_BACK: rtk_types::DurationMs = rtk_types::defaults::CLOCK_LEAD;
/// The devices of a principal whose admission evidence one peer journal read carries, and that
/// the principal's home broker checks.
const EVIDENCE: usize = 8;

/// The principal an identity event is about, refusing anything that is not one.
fn principal_of(event: &AuthorityEvent) -> BrokerResult<rtk_types::PrincipalId> {
    match event {
        AuthorityEvent::ControllerSetChange(statement)
            if !matches!(
                statement.statement.body,
                ControllerStatementBody::Veto { .. }
            ) =>
        {
            Ok(statement.statement.principal)
        }
        AuthorityEvent::ControllerVeto(statement)
            if matches!(
                statement.statement.body,
                ControllerStatementBody::Veto { .. }
            ) =>
        {
            Ok(statement.statement.principal)
        }
        AuthorityEvent::IdentityRecord { principal, .. } => Ok(*principal),
        _ => Err(BrokerError::refused(Outcome::Malformed)),
    }
}

fn receipt<P, J>(
    shared: &Shared<P, J>,
    principal: rtk_types::PrincipalId,
    position: u64,
    event: &AuthorityEvent,
    sequenced_at: rtk_types::Timestamp,
) -> BrokerResult<Signed<IdentitySequenced>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    Ok(Signed::sign(
        IdentitySequenced {
            principal,
            position,
            event: event.dedup_key()?.0,
            sequenced_at,
        },
        shared.keys.signing(),
    )?)
}

/// Check an identity authority's access to `principal`'s journal: signed, within the replay
/// window, for exactly this principal, by an identity-authority key that the pinned root of the
/// org certifies now, where the KT entry the org's authority published names the principal.
pub(crate) async fn authority_access<P, J>(
    shared: &Arc<Shared<P, J>>,
    access: &AuthorityAccess,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    verify_access(shared, access, Some(principal)).await
}

/// For a cluster poll the broker with the authenticated session has already checked
/// its principal against the shared log. Every node still checks the authority against its root.
pub(crate) async fn verify_access<P, J>(
    shared: &Arc<Shared<P, J>>,
    access: &AuthorityAccess,
    session: Option<rtk_types::PrincipalId>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let statement = &access.access.statement;
    let now = shared.now();
    let window = shared.limits.replay_window_ms;
    if session.is_some_and(|principal| statement.principal != principal)
        || statement.issued_at.saturating_since(now).as_millis() > window
        || now.saturating_since(statement.issued_at).as_millis() > window
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let org = statement.org;
    if crate::identity_admission::Vouched::abroad(shared, org) {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    let trust = crate::org_root::trust(shared, org).await?;
    crate::kt::refresh(shared).await?;
    let kt = shared.kt.clone();
    let access = access.clone();
    crate::space::run_compute(shared, move || {
        if let Some(principal) = session {
            let entry = kt.entry(principal)?.ok_or_else(BrokerError::not_found)?;
            if entry.credentials.is_empty()
                || entry
                    .credentials
                    .iter()
                    .any(|credential| credential.org != org)
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        }
        let (root, _) = trust.current()?;
        if access.authority.org != org || access.authority.verify(root, now).is_err() {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        access.access.verify(&access.authority.key)?;
        Ok(())
    })
    .await
}

/// Whether `event` is one of the records the identity authority of `access` journals for
/// `principal` (§4.1, §4.6, §4.7, §12.9): its veto of a one-key set's change, a re-issuance or a
/// re-establishment it announced, a renewed credential, or its expulsion, each about `principal`
/// and signed by the access's authority key; its declaration of one of the principal's devices (§12.1), whose signature every
/// reader checks; or the announcement of a device it admitted on the recovery signer's word, which
/// that device signed and cannot be trusted to send. Anything else a device or the recovery signer
/// signs goes in only through the principal's own sessions.
fn authority_record(
    event: &AuthorityEvent,
    principal: rtk_types::PrincipalId,
    access: &AuthorityAccess,
    now: rtk_types::Timestamp,
) -> bool {
    use rtk_identity::{AnnouncementSigner, IdentityRecord, RecoveryEventKind};
    let AuthorityEvent::IdentityRecord { record, .. } = event else {
        return false;
    };
    match IdentityRecord::decode(record) {
        Ok(IdentityRecord::AuthorityVeto { veto, authority }) => {
            veto.statement.principal == principal
                && authority == access.authority
                && veto.verify(&authority.key).is_ok()
        }
        Ok(IdentityRecord::Recovery {
            announcement,
            authority: Some(authority),
            ..
        }) => {
            let statement = &announcement.statement;
            statement.principal == principal
                && statement.signer == AnnouncementSigner::Authority
                && matches!(
                    statement.kind,
                    RecoveryEventKind::IdentityReissued
                        | RecoveryEventKind::ControllerSetReestablished
                )
                && authority == access.authority
                && announcement.verify(&authority.key).is_ok()
        }
        Ok(
            record @ IdentityRecord::Recovery {
                authority: None, ..
            },
        ) => announced_device(&record, principal, now).is_some(),
        Ok(IdentityRecord::Recertified {
            principal: owner, ..
        }) => owner == principal,
        Ok(IdentityRecord::Renewal(renewal)) => {
            renewal.credential.statement.principal_id == principal
                && renewal.authority == access.authority
                && renewal.credential.verify(&access.authority.key).is_ok()
        }
        Ok(IdentityRecord::Posture {
            principal: declared,
            ..
        }) => declared == principal,
        Ok(IdentityRecord::Expulsion {
            expulsion,
            authority,
        }) => {
            expulsion.statement.principal == principal
                && expulsion.statement.org == authority.org
                && authority == access.authority
                && expulsion.verify(&authority.key).is_ok()
        }
        _ => false,
    }
}

/// The renewed principal credential `event` carries, if it is one.
fn renewed_credential(event: &AuthorityEvent) -> Option<rtk_proto::PrincipalCredential> {
    let AuthorityEvent::IdentityRecord { record, .. } = event else {
        return None;
    };
    match rtk_identity::IdentityRecord::decode(record) {
        Ok(rtk_identity::IdentityRecord::Renewal(renewal)) => Some(renewal.credential.statement),
        _ => None,
    }
}

/// The device whose own recovery `record`, journaled `at`, announces, with the controllers it says it
/// brings and the change of the code it came with. One dated later than that opens no window, whoever
/// reads it.
fn announced_device(
    record: &rtk_identity::IdentityRecord,
    principal: rtk_types::PrincipalId,
    at: rtk_types::Timestamp,
) -> Option<(
    &Signed<rtk_proto::DeviceCertificate>,
    &rtk_identity::SpentCode,
)> {
    let rtk_identity::IdentityRecord::Recovery {
        announcement,
        authority: None,
        certificate: Some(certificate),
        controllers,
        code: Some(code),
    } = record
    else {
        return None;
    };
    (certificate.statement.principal == principal
        && !announcement.statement.proposed_at.is_ahead_of(at)
        && code.check(certificate).is_ok()
        && rtk_identity::RecoveryAnnouncement::of_recovered(
            announcement,
            &certificate.statement,
            controllers.as_ref(),
        )
        .is_ok())
    .then_some((certificate, code))
}

/// The devices of `entry` that a recovery signer admitted and this broker's log does not name yet.
fn newly_recovered<P, J>(
    shared: &Shared<P, J>,
    entry: &rtk_kt::KtEntry,
) -> BrokerResult<Vec<rtk_proto::DeviceCertificate>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let held = shared.kt.entry(entry.principal)?;
    Ok(entry
        .devices
        .iter()
        .filter(|device| {
            matches!(device.admitted_by, rtk_proto::Admitter::RecoverySigner(_))
                && !held
                    .as_ref()
                    .is_some_and(|held| held.devices.contains(device))
        })
        .cloned()
        .collect())
}

/// Where `entry` newly names a device that a recovery signer admitted: journal `records`, which
/// announce the recoveries of its principal in the order of their codes, and refuse the entry if that
/// device stays unannounced (§4.6). Each brings the code of the next, so the first one that is refused
/// ends this. What the log names already was announced.
pub(crate) async fn announce<P, J>(
    shared: &Arc<Shared<P, J>>,
    entry: &rtk_kt::KtEntry,
    records: Vec<rtk_identity::IdentityRecord>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    crate::kt::refresh(shared).await?;
    let new = newly_recovered(shared, entry)?;
    if new.is_empty() {
        return Ok(());
    }
    shared.journals.require_not_fail_closed()?;
    let held = shared.kt.entry(entry.principal)?;
    let listed = |device: rtk_types::DeviceId| {
        let mut devices = held.iter().flat_map(|held| &held.devices);
        devices.any(|held| held.device == device)
    };
    for record in records {
        let (certificate, _) = announced_device(&record, entry.principal, shared.now())
            .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?;
        if listed(certificate.statement.device) {
            continue;
        }
        let event = rtk_identity::IdentityEvent::Record(record)
            .to_authority()
            .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
        journal(shared, entry.principal, &event).await?;
    }
    require_announced(shared, entry).await
}

/// Refuse `entry` where it newly names a device that a recovery signer admitted and no
/// announcement of that is in the principal's journal, which the principal's devices and the
/// members of its spaces read (§4.6). [`crate::kt::list`] says which ways lead here.
pub(crate) async fn require_announced<P, J>(
    shared: &Arc<Shared<P, J>>,
    entry: &rtk_kt::KtEntry,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    crate::kt::refresh(shared).await?;
    let new = newly_recovered(shared, entry)?;
    if new.is_empty() {
        return Ok(());
    }
    let announced = recoveries(shared, entry.principal).await?.announced;
    let is_announced = |device: &rtk_proto::DeviceCertificate| {
        let mut certificates = announced.iter().map(|held| &held.certificate.statement);
        certificates.any(|held| held == device)
    };
    if new.iter().all(is_announced) {
        Ok(())
    } else {
        Err(BrokerError::refused(Outcome::PolicyDenied))
    }
}

/// A change of the recovery code that a device agreed to, with the code's consent to the removal it
/// settles, if it came with one.
type CodeChange = (
    Signed<rtk_identity::RecoveryKeyRotation>,
    Option<Signed<rtk_identity::DeviceSetRecoveryRemoval>>,
);

/// Whether `code` signed `change`.
fn made_with(change: &CodeChange, code: &rtk_crypto::VerifyingKey) -> bool {
    let (rotation, consent) = change;
    rotation.statement.old_key.is_none_or(|old| old == *code)
        && rotation.verify(code).is_ok()
        && consent
            .as_ref()
            .is_none_or(|consent| consent.verify(code).is_ok())
}

/// What a principal's journal says of the recoveries of its devices (§4.6), as far as this broker can
/// tell. A directory with the original enrollment uses the same replay as members.
#[derive(Default)]
pub(crate) struct Recoveries {
    checked: Option<rtk_identity::DeviceSet>,
    unusable: bool,
    admitters: std::collections::BTreeMap<rtk_types::DeviceId, rtk_proto::Admitter>,
    /// The keys of each device: the one it came in with, and those it rotated to.
    keys: std::collections::BTreeMap<rtk_types::DeviceId, Vec<rtk_crypto::VerifyingKey>>,
    /// The rotations of those keys, each with its place in the journal.
    rotations: Vec<(u64, rtk_identity::DeviceKeyRotation)>,
    /// The devices the journal let in, each as it came.
    admitted: Vec<rtk_proto::DeviceCertificate>,
    /// The code in force, from the first recovery on.
    codes: CodeHistory,
    /// The changes of the code that no recovery brought. Before the first recovery they alone tell
    /// that a code is used up.
    changes: Vec<CodeChange>,
    /// Each code after the first, with the device whose recovery brought it or that changed to it.
    brought: Vec<(rtk_crypto::VerifyingKey, rtk_types::DeviceId)>,
    /// The places of the announcements that somebody objected to.
    contested: std::collections::BTreeSet<u64>,
    /// The devices whose removal a device and the recovery code decided together.
    pub(crate) settled: std::collections::BTreeSet<rtk_types::DeviceId>,
    /// The announcement of each recovery that counts, one for each device.
    announced: Vec<Announced>,
    /// Every entry that changed the device set, the recoveries and the objections to them among them,
    /// each with its place and time. A device checks a recovery against all that came before it.
    history: Vec<(u64, rtk_types::Timestamp, AuthorityEvent)>,
}

/// The announcement of a recovery in a principal's journal.
struct Announced {
    device: rtk_types::DeviceId,
    certificate: Signed<rtk_proto::DeviceCertificate>,
    position: u64,
    /// The code it was made with, and the next one.
    code: [rtk_crypto::VerifyingKey; 2],
    event: rtk_identity::RecoveryEvent,
    /// The principal's devices immediately before.
    present: Vec<rtk_proto::DeviceCertificate>,
}

impl Recoveries {
    /// The authenticated link, including its original admitting signature.
    pub(crate) fn verified_link(
        &self,
        certificate: &Signed<rtk_proto::DeviceCertificate>,
    ) -> Option<bool> {
        self.checked.as_ref().map(|set| {
            set.verify_current_device(certificate, &certificate.statement.device_key)
                .is_ok()
        })
    }

    /// Was this precise journal entry accepted as a recovery by code (§9.3)?
    pub(crate) fn recorded_at(&self, position: u64) -> bool {
        self.announced
            .iter()
            .any(|event| event.position == position)
    }

    /// The recovered device that `device` is in the set through, if any.
    pub(crate) fn through(&self, mut device: rtk_types::DeviceId) -> Option<rtk_types::DeviceId> {
        for _ in 0..=self.admitters.len() {
            match self.admitters.get(&device)? {
                rtk_proto::Admitter::RecoverySigner(_) => return Some(device),
                rtk_proto::Admitter::Device(admitter) if *admitter != device => device = *admitter,
                _ => return None,
            }
        }
        None
    }

    /// Check a new announcement under the writer lease, including all past KT views.
    fn recovery<'a>(
        &self,
        record: &'a rtk_identity::IdentityRecord,
        principal: rtk_types::PrincipalId,
        at: rtk_types::Timestamp,
        listed: &[rtk_proto::DeviceCertificate],
        directory: Option<&rtk_kt::KtEntry>,
    ) -> BrokerResult<(
        &'a Signed<rtk_proto::DeviceCertificate>,
        &'a rtk_identity::SpentCode,
    )> {
        let (certificate, code) = announced_device(record, principal, at)
            .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?;
        let mut known = listed.iter().chain(&self.admitted);
        if known.any(|held| {
            held.device == certificate.statement.device
                || held.device_key == certificate.statement.device_key
        }) || self.holder(&certificate.statement.device_key).is_some()
            || self
                .checked
                .as_ref()
                .is_some_and(|set| set.device(certificate.statement.device).is_some())
        {
            return Err(BrokerError::refused(Outcome::DeviceDuplicate));
        }
        let rotation = &code.rotation.statement;
        if (self.unusable && rotation.role.is_none())
            || self
                .checked
                .as_ref()
                .is_some_and(|set| !set.code_may_follow(&code.rotation.statement))
        {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        // Older directory publications left the first code to the authority.
        let in_force = if let Some(role) = &rotation.role {
            // A role is independent of the code. Its temporary delegate never becomes
            // the code in force and may be used only for this exact announcement.
            let action =
                rtk_identity::RecoveryAction::Admit(Box::new(certificate.statement.clone()));
            self.checked.as_ref().is_some_and(|set| {
                directory.and_then(|entry| {
                    recovery_delegate(entry, set.history_root(), role, &action, at)
                }) == Some(code.signer)
            })
        } else {
            match self.codes.current() {
                Some(held) => held == code.signer,
                None => !self
                    .changes
                    .iter()
                    .any(|change| made_with(change, &code.signer)),
            }
        };
        if in_force
            && rotation.old_key.is_none_or(|old| old == code.signer)
            && rotation.new_key != code.signer
            && self.codes.may_follow(rotation)
        {
            Ok((certificate, code))
        } else {
            Err(BrokerError::refused(Outcome::PolicyInputStale))
        }
    }

    /// Judge a rotation or settlement with the keys the broker knows at this
    /// position. Only the device evidence differs from a member's replay.
    fn change_code(
        &mut self,
        index: usize,
        record: &rtk_identity::IdentityRecord,
        waiting: &mut Waiting,
    ) {
        use rtk_identity::{DeviceSetChange, IdentityRecord};
        let (rotation, signer, signature, settlement) = match record {
            IdentityRecord::DeviceSet(DeviceSetChange::RecoveryRotated {
                rotation,
                signer,
                device_signature,
            }) => (rotation, signer, device_signature, None),
            IdentityRecord::Settlement(held) => (
                &held.rotation,
                &held.signer,
                &held.device_signature,
                Some(held),
            ),
            _ => return,
        };
        let statement = &rotation.statement;
        let Some(by) = self.holder(signer) else {
            waiting.put(index, Awaits::Key(*signer));
            return;
        };
        if let Some(held) = settlement {
            if self.through(by).is_some()
                || self.settled.contains(&held.removed())
                || held.consent.statement.device != held.removed()
                || held.removal.verify(signer).is_err()
            {
                return;
            }
        } else if self.contested(by) {
            return;
        }
        if !agreed(signer, rotation, signature) {
            return;
        }
        let change = (
            rotation.clone(),
            settlement.map(|held| held.consent.clone()),
        );
        // Before the first recovery the authority alone knows the original
        // signer. Keep the evidence of spends for that first announcement.
        if self.codes.current().is_none() {
            self.changes.push(change.clone());
        }
        match self.codes.predecessor(statement) {
            Predecessor::Future(key) => waiting.put(index, Awaits::Code(key)),
            Predecessor::Past => {}
            Predecessor::Current => {
                if !self
                    .codes
                    .current()
                    .is_some_and(|code| made_with(&change, &code))
                {
                    return;
                }
                if self.codes.may_follow(statement) && self.codes.has_room(self.announced.len()) {
                    self.codes.record(statement, index);
                    if let Some(held) = settlement {
                        self.settled.insert(held.removed());
                    } else {
                        self.brought.push((statement.new_key, by));
                    }
                    waiting.wake([Awaits::Code(statement.new_key)]);
                } else if let Some(held) = settlement {
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Admission,
                        "settlement requires a fresh recovery signer",
                        principal = held.principal()
                    );
                }
            }
        }
    }

    /// The announcement of the recovery that brought `device`.
    fn recovery_of(&self, device: rtk_types::DeviceId) -> Option<&Announced> {
        self.announced
            .iter()
            .find(|announced| announced.device == device)
    }

    /// Whether somebody objected to the recovery that brought `device`, or to one that brought the
    /// code it was made with: the rule of its readers (`rtk-identity` `journal.rs`,
    /// `inherit_objections`).
    pub(crate) fn contested(&self, device: rtk_types::DeviceId) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        let mut next = self.through(device);
        while let Some(announced) = next
            .filter(|recovered| seen.insert(*recovered))
            .and_then(|recovered| self.recovery_of(recovered))
        {
            if self.contested.contains(&announced.position) {
                return true;
            }
            next = self
                .brought
                .iter()
                .find(|(code, _)| *code == announced.code[0])
                .and_then(|(_, by)| self.through(*by));
        }
        false
    }

    /// The keys of `device`, those it rotated away from among them (§4.5): what it said before stays
    /// its word.
    fn keys_of(&self, device: rtk_types::DeviceId) -> &[rtk_crypto::VerifyingKey] {
        self.keys.get(&device).map_or(&[], Vec::as_slice)
    }

    /// What a device of `principal` states of itself in `signed`, where that is its own word.
    pub(crate) fn standing<'a>(
        &self,
        signed: &'a Signed<rtk_identity::DeviceStanding>,
        principal: rtk_types::PrincipalId,
    ) -> Option<&'a rtk_identity::DeviceStanding> {
        self.keys_of(signed.statement.device)
            .iter()
            .find_map(|key| rtk_identity::DeviceStanding::verify(signed, principal, key).ok())
    }

    /// The keys of `device` from its `key` on, through the rotations the journal holds after `after`.
    fn keys_since(
        &self,
        device: rtk_types::DeviceId,
        key: rtk_crypto::VerifyingKey,
        after: u64,
    ) -> Vec<rtk_crypto::VerifyingKey> {
        let mut keys = vec![key];
        for (position, rotation) in &self.rotations {
            if *position > after
                && rotation.device == device
                && keys.last() == Some(&rotation.old_key)
            {
                keys.push(rotation.new_key);
            }
        }
        keys
    }

    fn signed_objection(
        &self,
        announced: &Announced,
        veto: &Signed<rtk_identity::DeviceControllerVeto>,
    ) -> bool {
        let key = veto.statement.signer;
        announced.present.iter().any(|held| {
            self.keys_since(held.device, held.device_key, announced.position)
                .contains(&key)
        }) && veto.verify(&key).is_ok()
    }

    /// The device that was there before `announced`, and the key of it that signed `signed`: the one
    /// it had then or one it rotated to since, by the rule its readers have (`rtk-identity`
    /// `controller.rs`, `has_objection`).
    fn signer<T: rtk_proto::Statement + serde::Serialize>(
        &self,
        announced: &Announced,
        signed: &Signed<T>,
    ) -> Option<(rtk_types::DeviceId, rtk_crypto::VerifyingKey)> {
        announced.present.iter().find_map(|held| {
            self.keys_since(held.device, held.device_key, announced.position)
                .into_iter()
                .find(|key| signed.verify(key).is_ok())
                .map(|key| (held.device, key))
        })
    }

    /// The device that has or had `key`.
    fn holder(&self, key: &rtk_crypto::VerifyingKey) -> Option<rtk_types::DeviceId> {
        self.keys
            .iter()
            .find(|(_, keys)| keys.contains(key))
            .map(|(device, _)| *device)
    }

    fn know(&mut self, device: rtk_types::DeviceId, key: rtk_crypto::VerifyingKey) {
        let keys = self.keys.entry(device).or_default();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }

    /// Only changes accepted by the common replay reach this point.
    fn learn(
        &mut self,
        position: u64,
        change: rtk_identity::DeviceSetChange,
        waiting: &mut Waiting,
    ) {
        use rtk_identity::DeviceSetChange;
        let (device, key) = match change {
            DeviceSetChange::Admitted { certificate, .. } => {
                let held = certificate.statement;
                self.admitters.insert(held.device, held.admitted_by);
                let pair = (held.device, held.device_key);
                self.admitted.push(held);
                pair
            }
            DeviceSetChange::KeyRotated { rotation, .. } => {
                let pair = (rotation.device, rotation.new_key);
                self.rotations.push((position, rotation));
                pair
            }
            _ => return,
        };
        self.know(device, key);
        waiting.wake([Awaits::Key(key)]);
    }
}

/// Whether the device with the key `signer` agreed to `rotation`. Without that no reader takes the change
/// on, and it uses no code up.
fn agreed(
    signer: &rtk_crypto::VerifyingKey,
    rotation: &Signed<rtk_identity::RecoveryKeyRotation>,
    signature: &rtk_crypto::Signature,
) -> bool {
    signer
        .verify(
            rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION,
            &rotation.statement,
            signature,
        )
        .is_ok()
}

/// Project the shared replay into the broker's appeal and publication records.
/// Current KT membership is not evidence of when a key held authority.
fn recorded(
    first: &Signed<rtk_proto::DeviceCertificate>,
    credential: &rtk_proto::PrincipalCredential,
    root: &rtk_identity::OrgRoot,
    entries: &[rtk_identity::JournaledIdentity],
    now: rtk_types::Timestamp,
) -> Result<Recoveries, rtk_identity::IdentityError> {
    use rtk_identity::{DeviceSetChange, IdentityEvent, IdentityRecord, RecoveryState, history};
    let owner = credential.principal_id;
    let first_code = history::first_binding(entries, &first.statement)
        .and_then(|(_, binding, alone)| alone.then_some(binding.statement.key));
    let index = rtk_identity::JournalIndex::of(entries);
    let initial = history::History::listed(
        first,
        first_code,
        credential.objection_windows.clone(),
        now,
        &index,
    )?
    .with_credential(credential)?;
    let controllers = credential.controller_set.as_ref();
    let history = initial.follow(
        entries,
        &mut rtk_identity::ContestedDevices::default(),
        controllers,
        Some(root),
    )?;
    let set = &history.set;
    let windows = &credential.objection_windows;
    let mut found = Recoveries {
        codes: CodeHistory::new(set.recovery_key()),
        unusable: first_code.is_none(),
        ..Default::default()
    };
    let recoveries = if let Some(initial_set) = controllers {
        let cx = rtk_identity::IdentityContext {
            owner,
            device_set: set,
            initial_set,
            root: Some(root),
            bindings: &[],
            kt_head_at: now,
            kt_max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
            windows,
            suspect: &[],
            recorded: &[],
            verifier: None,
        };
        let state = rtk_identity::replay_identity(entries, &cx, now)?;
        found.unusable |= found
            .codes
            .current()
            .is_some_and(|code| state.void_codes.contains(&code));
        state.recoveries
    } else {
        rtk_identity::replay_recoveries(entries, owner, set, Some(root), windows, now)?
    };
    for entry in &history.facts.chain {
        let cert = &entry.certificate.statement;
        found.know(cert.device, cert.device_key);
        found.admitters.insert(cert.device, cert.admitted_by);
        if set.device(cert.device).is_some_and(|d| d.is_active()) {
            found.admitted.push(cert.clone());
        }
    }
    for (position, change) in history.applied {
        match change {
            DeviceSetChange::KeyRotated { rotation, .. } => {
                found.know(rotation.device, rotation.new_key);
                found.rotations.push((position, rotation));
            }
            DeviceSetChange::Removed { removal, .. }
                if entries
                    .binary_search_by_key(&position, |e| e.position)
                    .is_ok_and(|i| {
                        matches!(
                            entries[i].event,
                            IdentityEvent::Record(IdentityRecord::Settlement(_))
                        )
                    }) =>
            {
                found.settled.insert(removal.statement.device);
            }
            _ => {}
        }
    }
    for recovery in recoveries {
        let position = recovery.position;
        let Ok(i) = entries.binary_search_by_key(&position, |e| e.position) else {
            continue;
        };
        let IdentityEvent::Record(record) = &entries[i].event else {
            continue;
        };
        let Some((certificate, spent)) = history::announced_device(record) else {
            continue;
        };
        let Some(event) = recovery.event else {
            continue;
        };
        if matches!(recovery.state, RecoveryState::Refused(_))
            || !history
                .facts
                .chain
                .iter()
                .any(|held| &held.certificate == certificate)
        {
            continue;
        }
        if recovery.state == RecoveryState::Vetoed {
            found.contested.insert(position);
        }
        found.announced.push(Announced {
            device: certificate.statement.device,
            certificate: certificate.clone(),
            position,
            code: [spent.signer, spent.rotation.statement.new_key],
            event,
            present: Vec::new(),
        });
    }
    found.checked = Some(history.set);
    Ok(found)
}

/// Read them. An objection counts from whom it counts for every reader: a device that was there
/// immediately before, or the recovery signer in force. Anything else that names a recovery changes
/// nothing.
///
/// A settlement counts only with the code that a recovery brought, or one that code handed over to: the
/// broker holds no other proof of whose code it is. So the person recovers first and settles after that.
pub(crate) async fn recoveries<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<Recoveries>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    replay_devices(shared, principal, None).await
}

async fn replay_devices<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    session: Option<&rtk_proto::DeviceCertificate>,
) -> BrokerResult<Recoveries>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use rtk_identity::{DeviceSetChange, IdentityRecord, RecoveryEventKind};
    let directory = crate::kt::held(shared, principal).await?;
    let windows = directory
        .as_ref()
        .and_then(|directory| directory.credentials.first())
        .map(|credential| credential.objection_windows.clone())
        .unwrap_or_default();
    let mut entries = Vec::new();
    let mut admissions = std::collections::HashSet::new();
    let mut first_spend = None;
    let mut recovered = std::collections::BTreeSet::new();
    let mut journaled = Vec::new();
    let mut after = 0u64;
    loop {
        let page = shared
            .journals
            .authority
            .read_from(
                Scope::Principal(principal),
                after.saturating_add(1),
                LOG_PAGE,
            )
            .await?;
        let Some(last) = page.last().map(|entry| entry.position()) else {
            break;
        };
        for entry in &page {
            let Some((event, data)) = crate::journal::recorded_event(entry.body())? else {
                continue;
            };
            if let Some(sequenced_at) = data.sequenced_at
                && let Ok(Some(identity)) = rtk_identity::IdentityEvent::from_authority(&event)
            {
                entries.push(rtk_identity::JournaledIdentity {
                    position: entry.position(),
                    sequenced_at,
                    event: identity,
                });
            }
            let AuthorityEvent::IdentityRecord { record, .. } = &event else {
                continue;
            };
            let (Ok(record), Some(at)) = (IdentityRecord::decode(record), data.sequenced_at) else {
                continue;
            };
            match &record {
                IdentityRecord::DeviceSet(DeviceSetChange::Admitted { certificate, .. }) => {
                    let c = &certificate.statement;
                    if matches!(c.admitted_by, rtk_proto::Admitter::Device(by) if by != c.device) {
                        // A rotated view retains the admission date and device id,
                        // but replaces both the key and the admitter.
                        admissions.insert((c.device, c.issued_at));
                    }
                }
                IdentityRecord::Recovery { .. } => {
                    if let Some((certificate, code)) = announced_device(&record, principal, at) {
                        // KT may first list this device after it rotated its key.
                        recovered.insert(certificate.statement.device);
                        first_spend.get_or_insert(code.signer);
                    }
                }
                _ => {}
            }
            journaled.push((entry.position(), at, event, record, data.present));
        }
        after = last;
    }
    if let Some(directory) = directory.as_ref()
        && let Some(first) = directory.attributes.iter().find_map(|attr| match attr {
            rtk_kt::KtAttribute::EnrollmentCertificate(first) => Some(first.as_ref()),
            _ => None,
        })
    {
        let credential = directory
            .credentials
            .first()
            .filter(|credential| {
                credential.principal_id == principal && first.statement.principal == principal
            })
            .ok_or_else(|| BrokerError::refused(Outcome::PolicyInputStale))?;
        let trust = crate::org_root::trust(shared, credential.org).await?;
        let (root, _) = trust.current()?;
        // A receipt dated before a clock correction cannot advance an objection deadline.
        let now = shared.now();
        let entries = rtk_identity::recertified(&entries, principal, |cert, time| {
            root.vouched(cert, time).is_ok()
        });
        let sink = shared.trace.get().map(Arc::as_ref);
        let mut checked = trace::traced(sink, first, credential, root, &entries, now)
            .map_err(|error| BrokerError::refused(error.outcome()))?;
        for (position, at, event, record, present) in journaled {
            if let Some(announcement) = checked
                .announced
                .iter_mut()
                .find(|a| a.position == position)
            {
                announcement.present = present.unwrap_or_default();
            }
            if record.target().is_some()
                || matches!(
                    record,
                    IdentityRecord::DeviceSet(_)
                        | IdentityRecord::Settlement(_)
                        | IdentityRecord::Recovery { .. }
                )
            {
                checked.history.push((position, at, event));
            }
        }
        return Ok(checked);
    }
    // Records from before the directory retained the first certificate.
    let listed = shared.kt.device_history(principal)?;
    // A current listing can include later rotations or a recovery being replayed.
    // Seed only devices whose first admission was outside the journal.
    let mut seen = std::collections::BTreeSet::new();
    let mut base: Vec<_> = listed
        .iter()
        .filter(|held| seen.insert(held.device))
        .filter(|held| {
            !recovered.contains(&held.device)
                && !matches!(held.admitted_by, rtk_proto::Admitter::RecoverySigner(_))
                && (listed.first() == Some(*held)
                    || !admissions.contains(&(held.device, held.issued_at)))
        })
        .cloned()
        .collect();
    // An org-enrolled device can open a session before its first KT
    // publication. Its verified enrollment still anchors its rotations.
    if let Some(cert) = session
        && matches!(cert.admitted_by, rtk_proto::Admitter::OrgEnrollment(_))
        && !seen.contains(&cert.device)
    {
        base.push(cert.clone());
    }
    let binding = base
        .first()
        .and_then(|first| rtk_identity::history::first_binding(&entries, first));
    let code = match binding {
        Some((_, binding, alone)) => alone.then_some(binding.statement.key),
        None => first_spend,
    };
    let now = shared.now();
    let applied =
        rtk_identity::history::listed_changes(principal, &base, code, &windows, &entries, now)
            .map_err(|error| BrokerError::from_outcome(&error))?;
    let mut applied = applied.into_iter().peekable();
    let mut found = Recoveries::default();
    if binding.is_some() {
        found.codes = CodeHistory::new(code);
    }
    for held in base {
        found.know(held.device, held.device_key);
        found.admitters.insert(held.device, held.admitted_by);
    }
    let mut waiting = Waiting::default();
    let mut changes = Vec::new();
    for (position, at, event, record, present) in journaled {
        if let Some(target) = record.target() {
            let counts = |announced: &&Announced| {
                at < announced.event.window_ends()
                    && announced
                        .event
                        .digest()
                        .is_ok_and(|digest| digest == target)
                    && match &record {
                        IdentityRecord::DeviceVeto(veto) => found.signed_objection(announced, veto),
                        IdentityRecord::RecoveryVeto(veto) => found
                            .codes
                            .current()
                            .is_some_and(|code| veto.verify(&code).is_ok()),
                        _ => false,
                    }
            };
            let objected: Vec<_> = found
                .announced
                .iter()
                .filter(counts)
                .map(|announced| announced.position)
                .collect();
            if !objected.is_empty() {
                found.contested.extend(objected);
                found.history.push((position, at, event));
            }
            continue;
        }
        match &record {
            IdentityRecord::Recovery { announcement, .. } => {
                if !matches!(applied.peek(), Some((at, DeviceSetChange::Admitted { .. })) if *at == position)
                {
                    continue;
                }
                applied.next();
                let (certificate, code) = announced_device(&record, principal, at)
                    .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?;
                let device = certificate.statement.device;
                let Ok(recovery) = rtk_identity::recovery_event(
                    principal,
                    RecoveryEventKind::RecoveredWithRecoveryKey,
                    Some(device),
                    announcement.statement.org,
                    announcement.statement.proposed_at,
                    at,
                    windows.at(at),
                ) else {
                    continue;
                };
                let present = present.unwrap_or_default();
                let next = code.rotation.statement.new_key;
                found.announced.push(Announced {
                    device,
                    certificate: certificate.clone(),
                    position,
                    code: [code.signer, next],
                    event: recovery,
                    present,
                });
                if found.codes.current().is_none() {
                    found.codes = CodeHistory::new(Some(code.signer));
                    found.changes.clear();
                }
                found
                    .codes
                    .record(&code.rotation.statement, found.history.len());
                waiting.wake([
                    Awaits::Code(next),
                    Awaits::Key(certificate.statement.device_key),
                ]);
                found.brought.push((next, device));
                found.admitted.push(certificate.statement.clone());
                found
                    .admitters
                    .entry(device)
                    .or_insert(certificate.statement.admitted_by);
                found.know(device, certificate.statement.device_key);
            }
            IdentityRecord::DeviceSet(DeviceSetChange::RecoveryRotated { .. })
            | IdentityRecord::Settlement(_) => {
                found.change_code(changes.len(), &record, &mut waiting);
                changes.push(record);
            }
            IdentityRecord::DeviceSet(_) => {}
            _ => continue,
        }
        while let Some((_, change)) = applied.next_if(|(at, _)| *at == position) {
            found.learn(position, change, &mut waiting);
        }
        while let Some((index, _)) = waiting.pop() {
            found.change_code(index, &changes[index], &mut waiting);
        }
        found.history.push((position, at, event));
    }
    Ok(found)
}

/// Answer a device that has no session here about a recovery of its principal (§4.6). An objection is
/// taken from every device the principal had immediately before the recovery, until its window
/// ends; the removal of a recovered device from one that holds the controllers in force, once
/// somebody objected. Nothing else is taken, and what is read is only how the device set changed: a
/// device that was away checks a recovery against the changes before it, other recoveries among them.
pub(crate) async fn appeal<P, J>(
    shared: &Arc<Shared<P, J>>,
    appeal: crate::wire::RecoveryAppeal,
) -> BrokerResult<Vec<IdentityLogEntry>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use crate::wire::RecoveryAppeal;
    use rtk_identity::{DeviceSetChange, IdentityRecord};
    shared.journals.require_not_fail_closed()?;
    let refused = || BrokerError::refused(Outcome::NotAdmitted);
    let expired = || BrokerError::refused(Outcome::PolicyInputStale);
    let principal = match &appeal {
        RecoveryAppeal::Read(read) => read.statement.principal,
        RecoveryAppeal::Object(veto) => veto.statement.principal,
        RecoveryAppeal::Remove { removal, .. } => removal.statement.principal,
    };
    let scope = Scope::Principal(principal);
    // Do not take a principal's lease on an unauthenticated request. Validate the
    // journal snapshot again under the lease before accepting a write.
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let before = shared.journals.authority.head(scope).await?;
    let revoked = shared
        .journals
        .authority_state(scope, crate::journal::revoked_principal_key())
        .await?;
    if revoked.is_some() || !journal_homed_here(shared, principal).await? {
        return Err(refused());
    }
    let now = shared.now();
    let recoveries = recoveries(shared, principal).await?;
    let mut until = None;
    let mut revokes = None;
    let record = match appeal {
        RecoveryAppeal::Read(read) => {
            let window = shared.limits.replay_window_ms;
            let at = read.statement.at;
            if at.saturating_since(now).as_millis() > window
                || now.saturating_since(at).as_millis() > window
            {
                return Err(refused());
            }
            let concerns = |announced: &Announced| {
                (now < announced.event.window_ends() || recoveries.contested(announced.device))
                    && recoveries.signer(announced, &read).is_some()
            };
            if !recoveries.announced.iter().any(concerns) {
                return Ok(Vec::new());
            }
            let mut entries = Vec::new();
            let mut bytes = 0;
            for (position, at, event) in recoveries.history {
                if position <= read.statement.after {
                    continue;
                }
                if bytes >= PAGE_BYTES {
                    break;
                }
                bytes += encode(&event)?.len();
                entries.push(IdentityLogEntry {
                    receipt: receipt(shared, principal, position, &event, at)?,
                    event,
                });
            }
            return Ok(entries);
        }
        RecoveryAppeal::Object(veto) => {
            let of = |announced: &&Announced| {
                announced
                    .event
                    .digest()
                    .is_ok_and(|digest| digest == veto.statement.change)
            };
            let announced = recoveries
                .announced
                .iter()
                .find(of)
                .filter(|announced| recoveries.signed_objection(announced, &veto))
                .ok_or_else(refused)?;
            if now >= announced.event.window_ends() {
                return Err(expired());
            }
            until = Some(announced.event.window_ends());
            IdentityRecord::DeviceVeto(veto)
        }
        RecoveryAppeal::Remove {
            removal,
            credential,
        } => {
            let recovered = removal.statement.device;
            if !recoveries.contested(recovered) {
                return Err(refused());
            }
            // Its readers take a removal with the key the device has where the journal holds it, and
            // from nobody who was removed.
            let (device, signer) = recoveries
                .recovery_of(recovered)
                .and_then(|announced| {
                    let (device, signer) = recoveries.signer(announced, &removal)?;
                    let latest = recoveries.keys_since(device, signer, announced.position);
                    (latest == [signer]).then_some((device, signer))
                })
                .ok_or_else(refused)?;
            if shared.is_revoked(principal, device).await? {
                return Err(refused());
            }
            let set = shared
                .kt
                .entry(principal)?
                .and_then(|entry| entry.controller_set)
                .ok_or_else(refused)?;
            let mut records = rtk_identity::CustodyRecords::default();
            for signed in standings(shared, principal).await? {
                if signed.statement.device == device
                    && let Some(standing) = recoveries.standing(&signed, principal)
                {
                    records.state(standing.clone());
                }
            }
            if !records.holds_controllers(device, &set) {
                return Err(refused());
            }
            // As of its issuance: one that lapsed since still says whose it is.
            let issued = credential.statement.issued_at;
            let verified = crate::session::verify_credential(shared, &credential, issued).await?;
            if verified.principal_id != principal {
                return Err(refused());
            }
            revokes = Some(*credential);
            IdentityRecord::DeviceSet(DeviceSetChange::Removed { removal, signer })
        }
    };
    let event = rtk_identity::IdentityEvent::Record(record)
        .to_authority()
        .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
    let lease = crate::authority::scope_lease(shared, scope).await?;
    if shared.journals.authority.head(scope).await?.hash != before.hash {
        use rtk_env::log::{Step, note};
        note!(
            Warn,
            Step::Broker,
            "principal journal changed during recovery appeal",
            principal,
            outcome = Outcome::CasConflict
        );
        return Err(BrokerError::refused(Outcome::CasConflict));
    }
    let receipt = journal_locked(shared, principal, &event, revokes, lease)
        .await?
        .receipt;
    // Its readers go by the time it was journaled at.
    if until.is_some_and(|until| receipt.statement.sequenced_at >= until) {
        return Err(expired());
    }
    Ok(vec![IdentityLogEntry { receipt, event }])
}

fn recovery_delegate(
    entry: &rtk_kt::KtEntry,
    root: Option<&rtk_identity::OrgRoot>,
    role: &rtk_identity::RecoveryRoleUse,
    action: &rtk_identity::RecoveryAction,
    at: rtk_types::Timestamp,
) -> Option<rtk_crypto::VerifyingKey> {
    let initial = entry.credentials.first()?.controller_set.as_ref()?;
    let grant = role
        .required_role(entry.principal, action, at, initial, root)
        .ok()?;
    entry.holds_role(&grant).then_some(role.mandate.delegate)
}

/// The devices of `principal` that the log or its journal names and nobody removed, where `record`, about
/// to be journaled `at`, announces a recovery by code: they are the ones that may object (§4.6). The log
/// follows the journal, so a device let in just before is in the journal alone, among them one that
/// another recovery brought. Refused where the recovery would not count for its readers.
async fn present<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    record: &rtk_identity::IdentityRecord,
    at: rtk_types::Timestamp,
) -> BrokerResult<Vec<rtk_proto::DeviceCertificate>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Only a complete log can establish that the proposed key has never been listed.
    crate::kt::refresh(shared).await?;
    shared.kt.require_complete()?;
    let directory = shared.kt.entry(principal)?;
    let known = recoveries(shared, principal).await?;
    known.recovery(
        record,
        principal,
        at,
        &shared.kt.device_history(principal)?,
        directory.as_ref(),
    )?;
    let listed = directory.map(|entry| entry.devices).unwrap_or_default();
    let mut present: Vec<rtk_proto::DeviceCertificate> = Vec::new();
    let legacy = listed.iter().filter(|_| known.checked.is_none());
    for held in legacy.chain(&known.admitted) {
        if known.settled.contains(&held.device)
            || present.iter().any(|other| other.device == held.device)
            || shared.is_revoked(principal, held.device).await?
        {
            continue;
        }
        let mut device = held.clone();
        let keys = known.keys_since(device.device, device.device_key, 0);
        if let Some(latest) = keys.last() {
            device.device_key = *latest;
        }
        present.push(device);
    }
    Ok(present)
}

/// Journal one identity event of the caller's own principal, or a record of the identity
/// authority under its access, and return its receipt. A recovery by code takes that access for the
/// caller's own principal too (§4.6): any device of a person could otherwise announce one that nobody
/// made, and with it lock the person out or let the 72 hours of a stolen code run out unseen. The
/// recovered device sends again what the authority journaled, and gets the first receipt.
pub(crate) async fn submit<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    submit: IdentitySubmit,
) -> BrokerResult<IdentityReceipt>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let principal = principal_of(&submit.event)?;
    if shared.caller_revoked(caller).await? {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    // Everybody who shares a space with the principal reads its journal, and none of them may read
    // whom it refuses (§3.3). What was journaled before statements were sealed is served as it is.
    if let AuthorityEvent::ControllerSetChange(statement) = &submit.event {
        let body = statement.statement.body.opened();
        // These local decisions never need an identity journal entry,
        // even though they too can be signed by a controller.
        if body.is_readable_consent()
            || matches!(
                body,
                ControllerStatementBody::ConsentNarrow(_)
                    | ControllerStatementBody::MentionPull { .. }
                    | ControllerStatementBody::AskAnswer { .. }
            )
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
    }
    let record = match rtk_identity::IdentityEvent::from_authority(&submit.event) {
        Ok(Some(rtk_identity::IdentityEvent::Record(record))) => Some(record),
        _ => None,
    };
    if let Some(rtk_identity::IdentityRecord::DeviceSet(
        rtk_identity::DeviceSetChange::RecoveryRotated { rotation, .. },
    )) = &record
        && let Some(proof) = &rotation.statement.controllers
        && !proof.grants.is_empty()
    {
        let entry = crate::kt::held(shared, principal)
            .await?
            .ok_or_else(|| BrokerError::refused(Outcome::PolicyInputStale))?;
        let now = shared.now();
        if entry.controller_set.as_ref() != Some(&proof.set)
            || proof.grants.iter().any(|grant| {
                !grant.role().is_ok_and(|role| {
                    role.valid_from <= now && now < role.expires && entry.holds_role(&role)
                })
            })
        {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Admission,
                "handover lacks a current controller grant",
                principal
            );
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
    }
    // Whom the code admitted comes in with its announcement alone.
    if let Some(rtk_identity::IdentityRecord::DeviceSet(rtk_identity::DeviceSetChange::Admitted {
        certificate,
        ..
    })) = &record
        && matches!(
            certificate.statement.admitted_by,
            rtk_proto::Admitter::RecoverySigner(_)
        )
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let recertified = matches!(
        record,
        Some(rtk_identity::IdentityRecord::Recertified { .. })
    );
    // Unauthenticated objections must never be amplified into work for every
    // reader. Removed devices use the separate historical appeal.
    let candidate = match &record {
        Some(rtk_identity::IdentityRecord::DeviceVeto(veto)) if principal == caller.principal => {
            let veto = veto.clone();
            let key = caller.key;
            Some(
                crate::space::run_compute(shared, move || {
                    Ok(veto.statement.signer == key && veto.verify(&key).is_ok())
                })
                .await?,
            )
        }
        Some(rtk_identity::IdentityRecord::RecoveryVeto(veto)) if principal == caller.principal => {
            let known = recoveries(shared, principal).await?;
            let key = known.codes.current();
            let root = known
                .checked
                .as_ref()
                .and_then(|set| set.history_root().cloned());
            let veto = veto.clone();
            let entry = if veto.statement.role.is_some() {
                crate::kt::held(shared, principal).await?
            } else {
                None
            };
            let now = shared.now();
            Some(
                crate::space::run_compute(shared, move || {
                    let signer = if let Some(role) = veto.statement.role.as_ref() {
                        entry.as_ref().and_then(|entry| {
                            let action =
                                rtk_identity::RecoveryAction::Object(veto.statement.change);
                            recovery_delegate(entry, root.as_ref(), role, &action, now)
                        })
                    } else {
                        key
                    };
                    Ok(signer.is_some_and(|key| veto.verify(&key).is_ok()))
                })
                .await?,
            )
        }
        _ => None,
    };
    if candidate == Some(false) {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Journal,
            "objection signature does not match the submitting device or current recovery signer",
            principal
        );
        return Err(BrokerError::refused(Outcome::SignatureInvalid));
    }
    let by_code = record.is_some_and(|record| record.is_recovery_by_code());
    let own = principal == caller.principal;
    if by_code
        && own
        && submit.authority.is_none()
        && shared
            .journals
            .holds(Scope::Principal(principal), submit.event.dedup_key()?)
            .await?
    {
        return journal(shared, principal, &submit.event).await;
    }
    if !own || by_code || recertified {
        let access = submit
            .authority
            .clone()
            .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?;
        authority_access(shared, &access, principal).await?;
        let event = submit.event.clone();
        let now = shared.now();
        let allowed = crate::space::run_compute(shared, move || {
            Ok(authority_record(&event, principal, &access, now))
        })
        .await?;
        if !allowed {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
    }
    let Some(removal) = crate::journal::removal_in(&submit.event) else {
        return journal(shared, principal, &submit.event).await;
    };
    // The journal entry revokes the device, so it takes what a revocation takes. One whose
    // revocation stands already only tells the members.
    let lock = shared.scope_lock(Scope::Principal(principal));
    let _serial = lock.lock().await;
    let lease = crate::authority::scope_lease(shared, Scope::Principal(principal)).await?;
    let device = removal.statement.device;
    let mut revokes = None;
    if !shared.journals.is_revoked(principal, device).await? {
        let target = rtk_proto::RevocationTarget::Device { principal, device };
        crate::authority::may_revoke(shared, caller, &target, removal.statement.ground.clone())
            .await?;
        revokes = Some(caller.credential.clone());
    }
    journal_locked(shared, principal, &submit.event, revokes, lease).await
}

/// The time of the next entry of `scope`'s identity journal: later than the last one, also when
/// this broker's clock was set back a little in between, because its readers take it in order.
async fn stamp<P, J>(shared: &Shared<P, J>, scope: Scope) -> BrokerResult<rtk_types::Timestamp>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let now = shared.now();
    shared.journals.settle(scope).await?;
    let mut through = shared
        .journals
        .primary
        .applied_head(JournalKind::Authority, scope)
        .await?
        .position;
    // Entries of other kinds, which carry no such time, may stand behind the last one.
    while through > 0 {
        let from = through.saturating_sub(LOG_PAGE as u64 - 1).max(1);
        let page = shared
            .journals
            .authority
            .read_from(scope, from, LOG_PAGE)
            .await?;
        for entry in page
            .iter()
            .rev()
            .filter(|entry| entry.position() <= through)
        {
            if let Some((_, data)) = crate::journal::recorded_event(entry.body())?
                && let Some(last) = data.sequenced_at
            {
                return Ok(if last.saturating_since(now) <= SET_BACK {
                    now.max(last.saturating_add(rtk_types::DurationMs::from_millis(1)))
                } else {
                    now
                });
            }
        }
        through = from - 1;
    }
    Ok(now)
}

/// Journal `event`, which the caller checked, in `principal`'s scope. The same event again keeps
/// its first position and time.
pub(crate) async fn journal<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    event: &AuthorityEvent,
) -> BrokerResult<IdentityReceipt>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let lock = shared.scope_lock(Scope::Principal(principal));
    let _serial = lock.lock().await;
    let lease = crate::authority::scope_lease(shared, Scope::Principal(principal)).await?;
    journal_locked(shared, principal, event, None, lease).await
}

/// [`journal`] for a caller that holds the lock of the principal's scope, because what it checked
/// must still hold when the event is journaled. With the principal's credential in `revokes`, the
/// event is the removal of a device that nothing else revoked: its sessions end here, and the peers
/// hear of it as of any revocation (§4.7, §18.6).
pub(crate) async fn journal_locked<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    event: &AuthorityEvent,
    revokes: Option<Signed<rtk_proto::PrincipalCredential>>,
    lease: rtk_store::SequencerLease,
) -> BrokerResult<IdentityReceipt>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // An entry that its readers cannot read would stop every one of them there for good.
    let readable = match rtk_identity::IdentityEvent::from_authority(event) {
        Ok(Some(readable)) if encode(event)?.len() <= MAX_EVENT_BYTES => readable,
        _ => return Err(BrokerError::refused(Outcome::Malformed)),
    };
    let scope = Scope::Principal(principal);
    // A revoked principal stays revoked: its credential is left to lapse (§4.1, §4.7). One that a
    // clock far ahead renewed is taken by nobody whose clock is right, so it is not journaled.
    if let Some(renewed) = renewed_credential(event)
        && (rtk_identity::overlong(renewed.expiry, shared.now())
            || shared
                .journals
                .authority_state(scope, crate::journal::revoked_principal_key())
                .await?
                .is_some())
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let now = stamp(shared, scope).await?;
    // The same recovery again is answered with its first entry, whatever came after it.
    let present = match &readable {
        rtk_identity::IdentityEvent::Record(record)
            if record.is_recovery_by_code()
                && !shared.journals.holds(scope, event.dedup_key()?).await? =>
        {
            Some(present(shared, principal, record, now).await?)
        }
        _ => None,
    };
    let revoking = revokes.is_some();
    let outcome = shared
        .journals
        .commit_authority_data(
            lease,
            event,
            event.dedup_key()?,
            crate::journal::AuthorityData {
                sequenced_at: Some(now),
                present,
                issuer: match &revokes {
                    Some(credential) => {
                        crate::authority::revocation_issuer(shared, credential).await?
                    }
                    None => None,
                },
                credential: revokes,
                ..Default::default()
            },
            |_| Box::pin(async { Ok(()) }),
        )
        .await?;
    if revoking {
        if let Some(removal) = crate::journal::removal_in(event) {
            crate::authority::end_device(shared, principal, removal.statement.device);
        }
        if let Some(federation) = &shared.federation {
            federation.confirmed_revocation();
        }
    }
    let (position, sequenced_at) = match outcome {
        AppendOutcome::Committed(head) => (head.position, now),
        // A retry is the same event: it keeps its first position and time.
        AppendOutcome::Deduplicated(entry) => {
            let (_, data) = crate::journal::authority_record(entry.body())?;
            (
                entry.position(),
                data.sequenced_at
                    .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?,
            )
        }
    };
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Journal,
        "identity event journaled",
        principal,
        position
    );
    Ok(IdentityReceipt {
        receipt: receipt(shared, principal, position, event, sequenced_at)?,
    })
}

/// Whether the caller's device and a device of `principal` are both members of `space`, as
/// this broker's roster of the space holds them, with what admitted the principal's devices
/// there (at most [`EVIDENCE`] of them); refused as not found otherwise, so a read learns
/// nothing about a space or a principal the caller does not share.
pub(crate) async fn co_member<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: rtk_types::SpaceId,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<(
    Vec<Signed<crate::identity_admission::AdmissionReceipt>>,
    bool,
)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    co_member_key(shared, caller.address(), caller.key, space, principal).await
}

pub(crate) async fn co_member_key<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: crate::DeviceAddress,
    key: rtk_crypto::VerifyingKey,
    space: rtk_types::SpaceId,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<(
    Vec<Signed<crate::identity_admission::AdmissionReceipt>>,
    bool,
)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Space(space);
    shared.journals.settle(scope).await?;
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    let bytes = tx
        .get_sequenced(StateTable::Registers, crate::space::roster_key())
        .await?
        .ok_or_else(BrokerError::not_found)?;
    let roster: crate::wire::Roster = decode(&bytes)?;
    // The caller is the member its roster entry records: that principal, with the key its
    // admitting commit named. A device ID alone is not; another principal may present the same
    // ID with its own key, and a key a commit has not admitted is no member's (§4.1, §4.9).
    let member = roster
        .member(caller.0, caller.1)
        .is_some_and(|entry| entry.key() == key);
    if !member || roster.devices_of(principal).next().is_none() {
        return Err(BrokerError::not_found());
    }
    let evidence = roster
        .members
        .values()
        .filter(|entry| entry.principal == principal)
        .filter_map(|entry| match &entry.journal_admission {
            Some(crate::wire::JournalAdmission::Admitted(receipt)) => Some((**receipt).clone()),
            _ => None,
        })
        .take(EVIDENCE)
        .collect();
    let proof_required = roster
        .members
        .values()
        .filter(|entry| entry.principal == principal)
        .all(|entry| entry.journal_admission.is_some());
    Ok((evidence, proof_required))
}

/// Whether the log of this broker names `principal`, and not as one of `org`'s. A principal has one
/// org for good (§4.1), and a first device that certified itself names none. So the authority of a
/// peer's org could vouch for somebody of this one, and what it says of them counts for nothing.
pub(crate) async fn of_another_org<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    org: rtk_types::OrgId,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    crate::kt::refresh(shared).await?;
    let kt = shared.kt.clone();
    crate::space::run_compute(shared, move || {
        Ok(kt.entry(principal)?.is_some_and(|entry| {
            !entry
                .credentials
                .iter()
                .any(|credential| credential.org == org)
        }))
    })
    .await
}

/// Whether this broker homes `principal`, and so holds its identity journal (§18.1). A broker
/// without peers homes every principal it serves; with peers, one homes the principals its KT
/// holds of the orgs no peer homes.
pub(crate) async fn journal_homed_here<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(federation) = shared.federation.clone() else {
        return Ok(true);
    };
    crate::kt::refresh(shared).await?;
    let kt = shared.kt.clone();
    crate::space::run_compute(shared, move || {
        Ok(kt.entry(principal)?.is_some_and(|entry| {
            !entry.credentials.is_empty()
                && entry
                    .credentials
                    .iter()
                    .all(|credential| federation.home_of(credential.org).is_none())
        }))
    })
    .await
}

/// A member's read of `principal`'s journal through `space`, which this broker sequences, when
/// a peer homes the principal: its journal is at that peer, the one pinned for the org the read
/// names, which serves it for the member on what admitted the principal's devices to the space
/// (`evidence`) and this broker's word that the space's roster holds the reader (§4.6, §18.1,
/// §18.2), or refuses it. Refused as unavailable when no peer homes that org or none answers,
/// rather than answered with an empty page.
async fn from_home<P, J>(
    shared: &Arc<Shared<P, J>>,
    read: &IdentityLogRead,
    space: rtk_types::SpaceId,
    reader: rtk_types::PrincipalId,
    visibility: &crate::session::Visibility,
    slots: &crate::lanes::PeerSlots,
    evidence: Vec<Signed<crate::identity_admission::AdmissionReceipt>>,
) -> BrokerResult<IdentityLog>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
    let federation = shared.federation.clone().ok_or_else(unavailable)?;
    let org = read.org.ok_or_else(unavailable)?;
    use futures::StreamExt;
    if evidence.is_empty() {
        return Err(BrokerError::not_found());
    }
    // A receipt is for its own signing home only. Do not reveal it to a
    // different partner merely because both are pinned for this org.
    let homes: Vec<_> = federation
        .homes(org)
        .map(|home| (home, federation.peer_line(home)))
        .collect();
    let sequencer = shared.sequencer_keys();
    let principal = read.principal;
    let asked = crate::space::run_compute(shared, move || {
        // A routing hint never changes the audience of an admission receipt.
        for receipt in &evidence {
            let validation = &receipt.statement.validation.statement;
            if validation.permission.statement.principal != principal
                || validation.permission.statement.org != org
            {
                return Err(BrokerError::refused(Outcome::TargetUnavailable));
            }
            validation.check_home(org)?;
        }
        let permits = crate::identity_admission::permits;
        Ok(homes
            .iter()
            .filter_map(|(home, key)| {
                let theirs: Vec<_> = evidence
                    .iter()
                    .filter(|receipt| permits(receipt, key, &sequencer, principal, space).is_ok())
                    .cloned()
                    .collect();
                (!theirs.is_empty()).then_some((*home, theirs))
            })
            .collect::<Vec<_>>())
    })
    .await?;
    if asked.is_empty() {
        return Err(unavailable());
    }
    // One session place for the read. Each pending call also uses its actual
    // partner's share, released on completion or when another answer wins.
    let _place = slots.reserve(&shared.limits)?;
    // Only a proven admission gives the home the longer time to answer.
    visibility.established().await;
    let mut answers: futures::stream::FuturesUnordered<_> = asked
        .into_iter()
        .map(|(home, theirs)| {
            let federation = &federation;
            async move {
                let _partner = slots.partner(home, &shared.limits)?;
                federation
                    .journal_read(home, principal, read.after, space, reader, theirs)
                    .await
            }
        })
        .collect();
    let mut refusal = unavailable();
    while let Some(result) = answers.next().await {
        match result {
            Ok(page) => return Ok(page),
            Err(error) => refusal = error,
        }
    }
    Err(refusal)
}

/// A home-signed historical validation and its named sequencer's completed admission
/// authenticate this read after device removal, rotation, consent expiry and primary restore.
/// Old primary-only remote-space tuples and captured consents grant nothing.
pub(crate) async fn homed_page<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    after: u64,
    space: rtk_types::SpaceId,
    peer: rtk_proto::BrokerId,
    mut evidence: Vec<Signed<crate::identity_admission::AdmissionReceipt>>,
) -> BrokerResult<Option<IdentityLog>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    if !journal_homed_here(shared, principal).await? {
        return Ok(None);
    }
    let key = shared
        .federation
        .as_ref()
        .map(|federation| federation.admission_keys(peer))
        .ok_or_else(BrokerError::not_found)?;
    let home = shared.keys.own_line();
    evidence.truncate(EVIDENCE);
    let valid = crate::space::run_compute(shared, move || {
        Ok(evidence.iter().any(|receipt| {
            crate::identity_admission::permits(receipt, &home, &key, principal, space).is_ok()
        }))
    })
    .await?;
    if !valid {
        return Err(BrokerError::not_found());
    }
    Ok(Some(page(shared, principal, after).await?))
}

/// The local sequencer authenticates the creator at creation and signs a
/// receipt for each later admission. A pending roster entry proves nothing.
pub(crate) async fn verify_local_membership<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    space: rtk_types::SpaceId,
    evidence: Vec<Signed<crate::identity_admission::AdmissionReceipt>>,
    proof_required: bool,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if proof_required {
        let keys = shared.sequencer_keys();
        let valid = crate::space::run_compute(shared, move || {
            Ok(evidence.iter().any(|receipt| {
                crate::identity_admission::permits(receipt, &keys, &keys, principal, space).is_ok()
            }))
        })
        .await?;
        if !valid {
            return Err(BrokerError::not_found());
        }
    }
    Ok(())
}

/// Read a principal's identity journal, with a receipt for every identity event: the caller's
/// own principal's, another principal's under its org identity authority's access, or that of
/// a principal of a space the caller is a member of, through that space.
pub(crate) async fn log<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    read: IdentityLogRead,
    visibility: &crate::session::Visibility,
    slots: &crate::lanes::PeerSlots,
) -> BrokerResult<IdentityLog>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if read.principal != caller.principal {
        match (&read.authority, read.space) {
            (Some(access), _) => authority_access(shared, access, read.principal).await?,
            (None, Some(space)) => {
                let (evidence, proof_required) =
                    co_member(shared, caller, space, read.principal).await?;
                if !journal_homed_here(shared, read.principal).await? {
                    if evidence.is_empty() {
                        return Err(BrokerError::not_found());
                    }
                    return from_home(
                        shared,
                        &read,
                        space,
                        caller.principal,
                        visibility,
                        slots,
                        evidence,
                    )
                    .await;
                }
                verify_local_membership(shared, read.principal, space, evidence, proof_required)
                    .await?;
            }
            (None, None) => return Err(BrokerError::not_found()),
        }
    }
    visibility.established().await;
    page(shared, read.principal, read.after).await
}

/// Everything the devices of `principal` stated of themselves in its identity journal, in order. A
/// recovered device states itself in the record of its recovery (§4.6), also where that is still open
/// or was objected to: its keys are then in no set in force.
pub(crate) async fn standings<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<Vec<rtk_proto::Signed<rtk_identity::DeviceStanding>>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Principal(principal);
    shared.journals.settle(scope).await?;
    let head = shared
        .journals
        .primary
        .applied_head(JournalKind::Authority, scope)
        .await?;
    let mut stated = Vec::new();
    let mut next = 1;
    while next <= head.position {
        let page = shared
            .journals
            .authority
            .read_from(scope, next, LOG_PAGE)
            .await?;
        let Some(last) = page.last().map(|entry| entry.position()) else {
            break;
        };
        for entry in &page {
            let Some((event, _)) = crate::journal::recorded_event(entry.body())? else {
                continue;
            };
            let Ok(Some(rtk_identity::IdentityEvent::Record(record))) =
                rtk_identity::IdentityEvent::from_authority(&event)
            else {
                continue;
            };
            match record {
                rtk_identity::IdentityRecord::DeviceStanding(standing) => stated.push(standing),
                rtk_identity::IdentityRecord::Recovery {
                    controllers: Some(controllers),
                    ..
                } => stated.push(controllers.standing),
                _ => {}
            }
        }
        next = last.saturating_add(1);
    }
    Ok(stated)
}

/// A page of `principal`'s identity journal after `after`, as the journal holds it.
async fn read_page<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    after: u64,
) -> BrokerResult<crate::JournalPage>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Principal(principal);
    shared.journals.settle(scope).await?;
    let head = shared
        .journals
        .primary
        .applied_head(JournalKind::Authority, scope)
        .await?;
    let mut through = after.min(head.position);
    let mut entries = Vec::new();
    let mut bytes = 0;
    if after < head.position {
        let page = shared
            .journals
            .authority
            .read_from(scope, after.saturating_add(1), LOG_PAGE)
            .await?;
        for entry in page {
            if entry.position() > head.position || bytes >= PAGE_BYTES {
                break;
            }
            through = entry.position();
            let Some((event, data)) = crate::journal::recorded_event(entry.body())? else {
                continue;
            };
            if !matches!(
                event,
                AuthorityEvent::ControllerSetChange(_)
                    | AuthorityEvent::ControllerVeto(_)
                    | AuthorityEvent::IdentityRecord { .. }
            ) {
                continue;
            }
            let Some(sequenced_at) = data.sequenced_at else {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            };
            bytes += encode(&event)?.len();
            entries.push((entry.position(), sequenced_at, event));
        }
    }
    Ok(crate::JournalPage {
        after,
        through,
        head: head.position,
        entries,
    })
}

/// A page of `principal`'s identity journal after `after`, with this broker's receipts.
async fn page<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    after: u64,
) -> BrokerResult<IdentityLog>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // A read straddling the deadline cannot prove there was no later veto.
    let read_at = shared.now();
    let read = read_page(shared, principal, after).await?;
    let through = read.through;
    let entries = read
        .entries
        .into_iter()
        .map(|(position, sequenced_at, event)| {
            Ok(IdentityLogEntry {
                receipt: receipt(shared, principal, position, &event, sequenced_at)?,
                event,
            })
        })
        .collect::<BrokerResult<Vec<_>>>()?;
    // What the page covers, signed with this broker's key: a broker that forwards it can move
    // no reader on through it, nor hold back an entry it covers.
    let progress = Signed::sign(
        IdentityLogProgress {
            read_at: (entries.is_empty() && through == after).then_some(read_at),
            principal,
            after,
            through,
            receipts: IdentityLogProgress::receipts(&entries)?,
        },
        shared.keys.signing(),
    )?;
    Ok(IdentityLog {
        entries,
        through,
        progress: Some(progress),
    })
}

/// Have the org's authority beside this broker read what `principal`'s identity journal holds that it
/// has not read, and do what it says then: journal its declarations of the principal's devices, and
/// list the devices that the journal admits (§4.1, §4.6, §12.9). Every member that reads the journal
/// and a daemon that is its org's authority come to the same device set. The word on a principal the
/// authority revoked is returned, for [`crate::authority::expel`]. With `sessions` a later word on
/// the principal's probation is journaled too (§13.3), and its devices connect anew.
pub(crate) async fn follow<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: Option<&crate::session::Sessions>,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<Vec<crate::router::Expelled>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(service) = &shared.enrollment else {
        return Ok(Vec::new());
    };
    shared.journals.require_not_fail_closed()?;
    // The authority says how far it has read: after a restart, that is nowhere.
    let mut page = crate::JournalPage {
        head: read_page(shared, principal, u64::MAX).await?.head,
        ..Default::default()
    };
    let mut read = None;
    loop {
        let head = page.head;
        let Some(followed) = service.follow(principal, page).await? else {
            return Ok(Vec::new());
        };
        if let (Some(sessions), Some(status)) = (sessions, followed.status) {
            crate::authority::later_status(shared, sessions, status).await?;
        }
        if let Some(news) = followed.news {
            for declaration in news.declarations {
                let event = rtk_identity::IdentityEvent::Record(declaration)
                    .to_authority()
                    .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
                journal(shared, principal, &event).await?;
            }
            crate::kt::list_principal(shared, news.authority, news.entry, news.recoveries).await?;
            return Ok(news.expelled);
        }
        if followed.through >= head {
            return Ok(Vec::new());
        }
        // Neither a page that leads nowhere nor one that is not taken is handed over for ever.
        if read.is_some_and(|read| followed.through <= read) {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        read = Some(followed.through);
        page = read_page(shared, principal, followed.through).await?;
    }
}

/// [`follow`] after `principal`'s journal changed. The change itself stands, so what stops this now
/// is left to the next round of [`crate::session::Sessions::watch_authority`].
pub(crate) async fn followed<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: Option<&crate::session::Sessions>,
    principal: rtk_types::PrincipalId,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Err(error) = follow(shared, sessions, principal).await {
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Journal,
            "the organization's authority reads a journal in a later round",
            principal,
            outcome = error.outcome()
        );
    }
}

/// Apply an identity-authority-signed KT publication.
pub(crate) async fn publish_kt<P, J>(
    shared: &Arc<Shared<P, J>>,
    publish: KtPublish,
) -> BrokerResult<KtPublished>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let publication = publish.publication.statement.clone();
    let now = shared.now();
    if publication.issued_at.saturating_since(now).as_millis() > shared.limits.replay_window_ms {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    // A partner cannot create a local KT entry that would shadow the real home.
    if crate::identity_admission::Vouched::abroad(shared, publication.org) {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    let entry = &publication.entry;
    if entry.credentials.is_empty()
        || entry.credentials.iter().any(|credential| {
            credential.principal_id != entry.principal
                || credential.org != publication.org
                || (credential.home_nonce.is_some() && credential.require_home().is_err())
        })
        || entry
            .devices
            .iter()
            .any(|device| device.principal != entry.principal)
        || encode(entry)?.len() > MAX_EVENT_BYTES
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let trust = crate::org_root::trust(shared, publication.org).await?;
    let signed = publish.publication.clone();
    crate::space::run_compute(shared, move || {
        let (root, authorities) = trust.current()?;
        // An org's authority gives names in the namespace its root signed, and in no other.
        for attribute in &signed.statement.entry.attributes {
            if let rtk_kt::KtAttribute::Handle(binding) = attribute
                && (binding.principal != signed.statement.entry.principal
                    || root.namespace()
                        != rtk_identity::normalize_handle(&binding.handle)
                            .ok()
                            .filter(|handle| handle.as_str() == binding.handle)
                            .map(|handle| handle.org)
                            .as_deref())
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        }
        if authorities.iter().any(|authority| {
            authority.verify(root, now).is_ok() && signed.verify(&authority.key).is_ok()
        }) {
            Ok(())
        } else {
            Err(BrokerError::refused(Outcome::SignatureInvalid))
        }
    })
    .await?;
    let principal = publication.entry.principal;
    // The entry reflects the principal's whole identity journal, so a publisher that has not
    // read the latest device-set change, binding or controller change cannot roll it back.
    let scope = Scope::Principal(principal);
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    shared.journals.settle(scope).await?;
    let journal = shared
        .journals
        .primary
        .applied_head(JournalKind::Authority, scope)
        .await?;
    if publication.journal != journal.position {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Journal,
            "the proposed KT entry does not reflect the current principal journal",
            principal,
            proposed = publication.journal,
            current = journal.position,
            outcome = Outcome::CasConflict
        );
        return Err(BrokerError::refused(Outcome::CasConflict));
    }
    require_announced(shared, &publication.entry).await?;
    let digest = crate::wire::kt_entry_digest(&publication.entry)?;
    let head = crate::kt::publish(
        shared,
        crate::kt::Replaces::Exactly(publication.org, publication.previous),
        rtk_kt::LookupIdentifier::Principal(principal),
        publication.entry.clone(),
        now,
    )
    .await?
    .head;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Journal,
        "identity authority KT publication",
        principal,
        size = head.size
    );
    Ok(KtPublished {
        size: head.size,
        root: head.root,
        entry: digest,
    })
}

/// A session can outlive its device key. Check at its home, also before
/// forwarding a burn to the broker that sequences the space (§4.5, §8.6).
pub(crate) async fn check_burn_key<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    request: &Signed<rtk_proto::BurnRequest>,
    now: rtk_types::Timestamp,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    request.verify(&caller.key)?;
    if request.statement.requester != caller.device {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let known = replay_devices(
        shared,
        caller.principal,
        Some(&caller.certificate.statement),
    )
    .await?;
    let stale = || BrokerError::refused(Outcome::PolicyInputStale);
    if let Some((position, _)) = known
        .rotations
        .iter()
        .find(|(_, rotation)| rotation.device == caller.device && rotation.old_key == caller.key)
    {
        let (_, replaced, _) = known
            .history
            .iter()
            .find(|(p, _, _)| p == position)
            .ok_or_else(stale)?;
        if !rtk_identity::history::previous_key_may_burn(
            *replaced,
            request.statement.requested_at,
            now,
        ) {
            return Err(stale());
        }
    }
    Ok(())
}
