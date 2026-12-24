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

use std::sync::Arc;

use rtk_proto::{AuthorityEvent, ControllerStatementBody, Scope, Signed};
use rtk_store::{
    AppendOutcome, ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable,
};
use rtk_types::Outcome;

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
const SET_BACK: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(1);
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
    let statement = &access.access.statement;
    let now = shared.now();
    let window = shared.limits.replay_window_ms;
    if statement.principal != principal
        || statement.issued_at.saturating_since(now).as_millis() > window
        || now.saturating_since(statement.issued_at).as_millis() > window
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let org = statement.org;
    let trust = crate::org_root::trust(shared, org).await?;
    let kt = shared.kt.clone();
    let access = access.clone();
    crate::space::run_compute(shared, move || {
        let entry = kt.entry(principal)?.ok_or_else(BrokerError::not_found)?;
        if entry.credentials.is_empty()
            || entry
                .credentials
                .iter()
                .any(|credential| credential.org != org)
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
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
) -> Option<&Signed<rtk_proto::DeviceCertificate>> {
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
        && announcement.statement.proposed_at <= at
        && code.check(certificate).is_ok()
        && rtk_identity::RecoveryAnnouncement::of_recovered(
            announcement,
            &certificate.statement,
            controllers.as_ref(),
        )
        .is_ok())
    .then_some(certificate)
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

/// Journal the announcements among `records` of the devices that `entry` newly names and a
/// recovery signer admitted, and refuse the entry if one of those stays unannounced (§4.6).
pub(crate) async fn announce<P, J>(
    shared: &Arc<Shared<P, J>>,
    entry: &rtk_kt::KtEntry,
    records: Vec<rtk_identity::IdentityRecord>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let new = newly_recovered(shared, entry)?;
    if new.is_empty() {
        return Ok(());
    }
    shared.journals.require_not_fail_closed()?;
    for record in records {
        let named = announced_device(&record, entry.principal, shared.now())
            .is_some_and(|held| new.contains(&held.statement));
        if !named {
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
    let new = newly_recovered(shared, entry)?;
    if new.is_empty() {
        return Ok(());
    }
    let scope = Scope::Principal(entry.principal);
    let mut announced = Vec::new();
    let mut after = 0u64;
    loop {
        let page = shared
            .journals
            .authority
            .read_from(scope, after.saturating_add(1), LOG_PAGE)
            .await?;
        let Some(last) = page.last().map(|entry| entry.position()) else {
            break;
        };
        for journaled in &page {
            let Some((AuthorityEvent::IdentityRecord { record, .. }, data)) =
                crate::journal::recorded_event(journaled.body())?
            else {
                continue;
            };
            if let Ok(record) = rtk_identity::IdentityRecord::decode(&record)
                && let Some(at) = data.sequenced_at
                && let Some(certificate) = announced_device(&record, entry.principal, at)
                && let rtk_identity::IdentityRecord::Recovery {
                    code: Some(code), ..
                } = &record
            {
                let codes = [code.signer, code.rotation.statement.new_key];
                announced.push((certificate.statement.clone(), codes));
            }
        }
        after = last;
    }
    // One announced ahead of the recovery that brings its code could not be checked by anybody who
    // read it, and opened no window.
    let brings = |code, (_, [_, next]): &(_, [rtk_crypto::VerifyingKey; 2])| *next == code;
    let visible = |device: &rtk_proto::DeviceCertificate| {
        announced
            .iter()
            .enumerate()
            .any(|(index, (held, [code, _]))| {
                let (before, after) = announced.split_at(index);
                held == device
                    && (before.iter().any(|earlier| brings(*code, earlier))
                        || !after.iter().any(|later| brings(*code, later)))
            })
    };
    if new.iter().all(visible) {
        Ok(())
    } else {
        Err(BrokerError::refused(Outcome::PolicyDenied))
    }
}

/// What a principal's journal says of the recoveries of its devices (§4.6), as far as this broker can
/// tell: it never learns the first recovery signer from the principal's org.
#[derive(Default)]
pub(crate) struct Recoveries {
    admitters: std::collections::BTreeMap<rtk_types::DeviceId, rtk_proto::Admitter>,
    /// The keys of each device: the one it came in with, and those it rotated to.
    keys: std::collections::BTreeMap<rtk_types::DeviceId, Vec<rtk_crypto::VerifyingKey>>,
    /// The rotations of those keys, each with its place in the journal.
    rotations: Vec<(u64, rtk_identity::DeviceKeyRotation)>,
    /// The devices the journal let in, each as it came.
    admitted: Vec<rtk_proto::DeviceCertificate>,
    /// The devices that the log names, each with its key now.
    listed: std::collections::BTreeMap<rtk_types::DeviceId, rtk_crypto::VerifyingKey>,
    /// Each code after the first, with the device whose recovery brought it or that changed to it.
    brought: Vec<(rtk_crypto::VerifyingKey, rtk_types::DeviceId)>,
    /// The places of the announcements that somebody objected to.
    contested: std::collections::BTreeSet<u64>,
    /// The devices whose removal a device and the recovery code decided together.
    pub(crate) settled: std::collections::BTreeSet<rtk_types::DeviceId>,
    /// The first announcement of each recovery, told apart by the device's certificate: anybody can
    /// put another one under the same device ID.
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

    /// The recovered devices whose codes lead to `code`, one after the other. Until the log names
    /// them, this alone tells them from a device that somebody made up a code for.
    fn leading_to(
        &self,
        mut code: rtk_crypto::VerifyingKey,
    ) -> std::collections::BTreeSet<rtk_types::DeviceId> {
        let mut devices = std::collections::BTreeSet::new();
        for announced in self.announced.iter().rev() {
            let [spent, next] = announced.code;
            if next == code {
                devices.insert(announced.device);
                code = spent;
            }
        }
        devices
    }

    /// The announcements of `device`: of the one that the log names, where it names one by that ID.
    fn recoveries_of(&self, device: rtk_types::DeviceId) -> impl Iterator<Item = &Announced> {
        self.announced.iter().filter(move |announced| {
            announced.device == device
                && self.is_listed(&announced.certificate, announced.position) != Some(false)
        })
    }

    /// Whether the log names the device of `certificate`, which the journal holds at `position`, with
    /// the key it came in with or one it rotated to since. `None` where it names none by that ID.
    fn is_listed(
        &self,
        certificate: &Signed<rtk_proto::DeviceCertificate>,
        position: u64,
    ) -> Option<bool> {
        let held = &certificate.statement;
        let listed = self.listed.get(&held.device)?;
        Some(
            self.keys_since(held.device, held.device_key, position)
                .contains(listed),
        )
    }

    /// Whether somebody objected to the recovery that brought `device`, or to one that brought the
    /// code it was made with: the rule of its readers (`rtk-identity` `journal.rs`,
    /// `inherit_objections`).
    pub(crate) fn contested(&self, device: rtk_types::DeviceId) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        let mut next = self.through(device);
        while let Some(recovered) = next.filter(|recovered| seen.insert(*recovered)) {
            if self
                .recoveries_of(recovered)
                .any(|announced| self.contested.contains(&announced.position))
            {
                return true;
            }
            next = self
                .recoveries_of(recovered)
                .find_map(|announced| {
                    self.brought
                        .iter()
                        .find(|(code, _)| *code == announced.code[0])
                })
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

    fn know(&mut self, device: rtk_types::DeviceId, key: rtk_crypto::VerifyingKey) {
        let keys = self.keys.entry(device).or_default();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }

    /// Take on a change of the device set. Whoever may write to the journal can put anything in it, so
    /// only what a known key signed counts.
    fn change(&mut self, change: &rtk_identity::DeviceSetChange) {
        use rtk_identity::DeviceSetChange;
        match change {
            DeviceSetChange::Admitted {
                certificate,
                signer,
            } => {
                let held = &certificate.statement;
                let known = matches!(held.admitted_by, rtk_proto::Admitter::Device(admitter)
                    if admitter != held.device && self.keys_of(admitter).contains(signer));
                if known && certificate.verify(signer).is_ok() {
                    self.admitters
                        .entry(held.device)
                        .or_insert(held.admitted_by);
                    self.know(held.device, held.device_key);
                    self.admitted.push(held.clone());
                }
            }
            DeviceSetChange::KeyRotated { rotation, .. }
                if self.keys_of(rotation.device).contains(&rotation.old_key)
                    && rotation.verify().is_ok() =>
            {
                self.know(rotation.device, rotation.new_key);
            }
            _ => {}
        }
    }
}

/// Read them. An objection counts from whom it counts for every reader: a device that was there
/// immediately before, or the recovery signer in force. Anything else that names a recovery changes
/// nothing.
///
/// A settlement counts only with the recovery signer that a device in the log came in with, or one
/// that signer handed over to: the broker holds no other proof of whose code it is. So the person
/// recovers first and settles after that.
pub(crate) async fn recoveries<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<Recoveries>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use rtk_identity::{DeviceSetChange, IdentityRecord, RecoveryEventKind};
    let window = rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW;
    let listed = shared
        .kt
        .entry(principal)?
        .map(|entry| entry.devices)
        .unwrap_or_default();
    let mut found = Recoveries::default();
    for device in &listed {
        found.know(device.device, device.device_key);
        found.listed.insert(device.device, device.device_key);
        // The log names the devices as they are now. One that rotated its key admitted that itself
        // (§4.5): who let the device in is in the journal, like everything of those that are gone.
        if device.admitted_by != rtk_proto::Admitter::Device(device.device) {
            found.admitters.insert(device.device, device.admitted_by);
        }
    }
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
            let AuthorityEvent::IdentityRecord { record, .. } = &event else {
                continue;
            };
            let (Ok(record), Some(at)) = (IdentityRecord::decode(record), data.sequenced_at) else {
                continue;
            };
            // Which device the log names is known only with every rotation.
            if let IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated { rotation, .. }) = &record
                && rotation.verify().is_ok()
            {
                found.rotations.push((entry.position(), rotation.clone()));
            }
            journaled.push((entry.position(), at, event, record, data.present));
        }
        after = last;
    }
    let mut code: Option<rtk_crypto::VerifyingKey> = None;
    for (position, at, event, record, present) in journaled {
        if let Some(target) = record.target() {
            let counts = |announced: &&Announced| {
                at < announced.event.window_ends()
                    && announced
                        .event
                        .digest()
                        .is_ok_and(|digest| digest == target)
                    && match &record {
                        IdentityRecord::DeviceVeto(veto) => found.signer(announced, veto).is_some(),
                        IdentityRecord::RecoveryVeto(veto) => {
                            code.is_some_and(|code| veto.verify(&code).is_ok())
                        }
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
            IdentityRecord::Recovery {
                announcement,
                code: Some(spent),
                ..
            } => {
                let Some(certificate) = announced_device(&record, principal, at) else {
                    continue;
                };
                let device = certificate.statement.device;
                let recovery = rtk_identity::recovery_event(
                    principal,
                    RecoveryEventKind::RecoveredWithRecoveryKey,
                    Some(device),
                    announcement.statement.org,
                    announcement.statement.proposed_at,
                    at,
                    window,
                );
                if let Ok(recovery) = recovery
                    && found
                        .announced
                        .iter()
                        .all(|held| held.certificate != *certificate)
                {
                    let present = present.unwrap_or_default();
                    for held in &present {
                        found.know(held.device, held.device_key);
                    }
                    found.admitted.push(certificate.statement.clone());
                    found.announced.push(Announced {
                        device,
                        certificate: certificate.clone(),
                        position,
                        code: [spent.signer, spent.rotation.statement.new_key],
                        event: recovery,
                        present,
                    });
                    // The log lists the device, which its authority checked: whoever signed
                    // its certificate is the recovery signer.
                    let listed = found.is_listed(certificate, position) == Some(true);
                    let next = spent.rotation.statement.new_key;
                    let in_force = code.map_or(listed, |code| code == spent.signer);
                    if in_force {
                        code = Some(next);
                    }
                    if in_force || listed {
                        found.brought.push((next, device));
                    }
                }
                // Under the ID of another device it says nothing about that one.
                if found.is_listed(certificate, position) != Some(false) {
                    found
                        .admitters
                        .entry(device)
                        .or_insert(certificate.statement.admitted_by);
                    found.know(device, certificate.statement.device_key);
                }
            }
            IdentityRecord::DeviceSet(change) => {
                found.change(change);
                if let DeviceSetChange::RecoveryRotated {
                    rotation, signer, ..
                } = change
                    && code.is_some_and(|code| rotation.verify(&code).is_ok())
                {
                    let next = rotation.statement.new_key;
                    code = Some(next);
                    let by = found.keys.iter().find(|(_, keys)| keys.contains(signer));
                    if let Some(by) = by.map(|(device, _)| *device) {
                        found.brought.push((next, by));
                    }
                }
            }
            IdentityRecord::Settlement(settlement) => {
                let by = listed
                    .iter()
                    .find(|device| found.keys_of(device.device).contains(&settlement.signer));
                if let Some(held) = code
                    && by.is_some_and(|by| found.through(by.device).is_none())
                    && settlement.consent.statement.device == settlement.removed()
                    && settlement.consent.verify(&held).is_ok()
                    && settlement.rotation.verify(&held).is_ok()
                    && settlement.removal.verify(&settlement.signer).is_ok()
                {
                    found.settled.insert(settlement.removed());
                    code = Some(settlement.rotation.statement.new_key);
                }
            }
            _ => continue,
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
    let revoked = shared
        .journals
        .authority_state(scope, crate::journal::revoked_principal_key())
        .await?;
    if revoked.is_some() || !journal_homed_here(shared, principal).await? {
        return Err(refused());
    }
    // What is checked here still holds when it is journaled, also after waiting for others.
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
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
                .filter(|announced| recoveries.signer(announced, &veto).is_some())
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
                .recoveries_of(recovered)
                .find_map(|announced| {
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
    let receipt = journal_locked(shared, principal, &event, revokes)
        .await?
        .receipt;
    // Its readers go by the time it was journaled at.
    if until.is_some_and(|until| receipt.statement.sequenced_at >= until) {
        return Err(expired());
    }
    Ok(vec![IdentityLogEntry { receipt, event }])
}

/// The devices of `principal` that the log or its journal names and nobody removed, where `event`
/// announces that a recovery signer admitted another: they are the ones that may object (§4.6). The
/// log follows the journal, so a device let in just before is in the journal alone, among them one
/// that another recovery brought.
async fn present<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    event: &AuthorityEvent,
) -> BrokerResult<Option<Vec<rtk_proto::DeviceCertificate>>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let AuthorityEvent::IdentityRecord { record, .. } = event else {
        return Ok(None);
    };
    let Ok(rtk_identity::IdentityRecord::Recovery {
        certificate: Some(certificate),
        code: Some(spent),
        ..
    }) = rtk_identity::IdentityRecord::decode(record)
    else {
        return Ok(None);
    };
    let listed = shared
        .kt
        .entry(principal)?
        .map(|entry| entry.devices)
        .unwrap_or_default();
    let known = recoveries(shared, principal).await?;
    let before = known.leading_to(spent.signer);
    let of_known_origin = |device: &rtk_proto::DeviceCertificate| {
        known.through(device.device).is_none_or(|through| {
            before.contains(&through) || listed.iter().any(|held| held.device == through)
        })
    };
    let mut candidates = listed.clone();
    candidates.extend(
        known
            .admitted
            .iter()
            .filter(|device| of_known_origin(device))
            .cloned(),
    );
    let mut present: Vec<rtk_proto::DeviceCertificate> = Vec::new();
    for mut device in candidates {
        if device.device == certificate.statement.device
            || known.settled.contains(&device.device)
            || present.iter().any(|held| held.device == device.device)
            || shared.is_revoked(principal, device.device).await?
        {
            continue;
        }
        let keys = known.keys_since(device.device, device.device_key, 0);
        if let Some(latest) = keys.last() {
            device.device_key = *latest;
        }
        present.push(device);
    }
    Ok(Some(present))
}

/// Journal one identity event of the caller's own principal, or a record of the identity
/// authority under its access, and return its receipt.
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
    if shared.is_revoked(caller.principal, caller.device).await? {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    if principal != caller.principal {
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
    let device = removal.statement.device;
    let mut revokes = None;
    if !shared.journals.is_revoked(principal, device).await? {
        let target = rtk_proto::RevocationTarget::Device { principal, device };
        crate::authority::may_revoke(shared, caller, &target, None).await?;
        revokes = Some(caller.credential.clone());
    }
    journal_locked(shared, principal, &submit.event, revokes).await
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
    journal_locked(shared, principal, event, None).await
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
) -> BrokerResult<IdentityReceipt>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // An entry that its readers cannot read would stop every one of them there for good.
    if encode(event)?.len() > MAX_EVENT_BYTES
        || !matches!(
            rtk_identity::IdentityEvent::from_authority(event),
            Ok(Some(_))
        )
    {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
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
    let present = present(shared, principal, event).await?;
    let lease = crate::authority::scope_lease(shared, scope).await?;
    let now = stamp(shared, scope).await?;
    let outcome = shared
        .journals
        .commit_authority_data(
            lease,
            event,
            event.dedup_key()?,
            crate::journal::AuthorityData {
                sequenced_at: Some(now),
                present,
                credential: revokes.clone(),
                ..Default::default()
            },
            |_| Box::pin(async { Ok(()) }),
        )
        .await?;
    if let Some(credential) = revokes
        && let Some(removal) = crate::journal::removal_in(event)
    {
        crate::authority::end_device(shared, principal, removal.statement.device);
        if let Some(federation) = &shared.federation {
            federation.broadcast(&credential, &crate::journal::revocation_by(&removal)?);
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
    tracing::info!(%principal, position, "identity event journaled");
    Ok(IdentityReceipt {
        receipt: receipt(shared, principal, position, event, sequenced_at)?,
    })
}

/// Whether the caller's device and a device of `principal` are both members of `space`, as
/// this broker's roster of the space holds them, with what admitted the principal's devices
/// there (at most [`EVIDENCE`] of them); refused as not found otherwise, so a read learns
/// nothing about a space or a principal the caller does not share.
async fn co_member<P, J>(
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
        .members
        .get(&caller.device)
        .is_some_and(|entry| entry.principal == caller.principal && entry.key() == caller.key);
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
    evidence: Vec<Signed<crate::identity_admission::AdmissionReceipt>>,
) -> BrokerResult<IdentityLog>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
    let federation = shared.federation.clone().ok_or_else(unavailable)?;
    let home = read
        .org
        .and_then(|org| federation.home_of(org))
        .ok_or_else(unavailable)?;
    federation
        .journal_read(home, read.principal, read.after, space, reader, evidence)
        .await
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
        .and_then(|federation| federation.peer_key(peer))
        .ok_or_else(BrokerError::not_found)?;
    let home = shared.keys.verifying_key();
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

/// Read a principal's identity journal, with a receipt for every identity event: the caller's
/// own principal's, another principal's under its org identity authority's access, or that of
/// a principal of a space the caller is a member of, through that space.
pub(crate) async fn log<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    read: IdentityLogRead,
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
                    return from_home(shared, &read, space, caller.principal, evidence).await;
                }
                if proof_required {
                    let key = shared.keys.verifying_key();
                    let principal = read.principal;
                    let valid = crate::space::run_compute(shared, move || {
                        Ok(evidence.iter().any(|receipt| {
                            crate::identity_admission::permits(
                                receipt, &key, &key, principal, space,
                            )
                            .is_ok()
                        }))
                    })
                    .await?;
                    if !valid {
                        return Err(BrokerError::not_found());
                    }
                }
            }
            (None, None) => return Err(BrokerError::not_found()),
        }
    }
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
            entries.push(IdentityLogEntry {
                receipt: receipt(shared, principal, entry.position(), &event, sequenced_at)?,
                event,
            });
        }
    }
    // What the page covers, signed with this broker's key: a broker that forwards it can move
    // no reader on through it, nor hold back an entry it covers.
    let progress = Signed::sign(
        IdentityLogProgress {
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
    let entry = &publication.entry;
    if entry.credentials.is_empty()
        || entry.credentials.iter().any(|credential| {
            credential.principal_id != entry.principal || credential.org != publication.org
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
    shared.journals.settle(scope).await?;
    let journal = shared
        .journals
        .primary
        .applied_head(JournalKind::Authority, scope)
        .await?;
    if publication.journal != journal.position {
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
    tracing::info!(%principal, size = head.size, "identity authority KT publication");
    Ok(KtPublished {
        size: head.size,
        root: head.root,
        entry: digest,
    })
}
