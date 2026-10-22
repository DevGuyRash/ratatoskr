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
//! devices to the space as its roster holds it. The peer serves a principal it homes only for a
//! space one of the principal's devices consented to join (§4.3): a join-consent for that space
//! signed with the key of a device certificate the principal's KT entry there lists. That
//! evidence exists from the device's admission on, before the principal ever uses the space, and
//! the sequencer presents it with every read, so it needs nothing this broker saw of the
//! principal's traffic and survives a restore of its records. The peer remembers that the asking
//! peer showed it, so a device the principal later removes or rotates does not end the
//! entitlement. Then it takes the sequencer's word that its roster holds the reader, and signs
//! the receipts and the page itself. A broker's endpoints verify those with the peer keys it
//! signs in its peer directory.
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
    IdentityReceipt, IdentitySequenced, IdentitySubmit, JoinEvidence, KtPublish, KtPublished,
    decode, encode,
};

/// The largest identity event the journal accepts. Statements, vetoes and announcements are a
/// few kilobytes; a controller set with external key material stays well within this.
const MAX_EVENT_BYTES: usize = 128 * 1024;
/// Entries returned by one journal read.
const LOG_PAGE: usize = 128;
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
async fn authority_access<P, J>(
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
    let anchor = shared
        .anchor(org)
        .cloned()
        .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))?;
    let kt = shared.kt.clone();
    let access = access.clone();
    crate::space::run_compute(shared, move || {
        let entry = kt.entry(principal).ok_or_else(BrokerError::not_found)?;
        if entry.credentials.is_empty()
            || entry
                .credentials
                .iter()
                .any(|credential| credential.org != org)
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let root = rtk_identity::OrgRoot::new(anchor.org, anchor.root);
        if access.authority.org != org || access.authority.verify(&root, now).is_err() {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        access.access.verify(&access.authority.key)?;
        Ok(())
    })
    .await
}

/// Whether `event` is one of the records the identity authority of `access` journals for
/// `principal` (§4.6, §12.9): its veto of a one-key set's change, or a re-issuance or a
/// re-establishment it announced, each about `principal` and signed by the access's authority
/// key. Anything a device or the recovery signer signs goes in only through the principal's
/// own sessions.
fn authority_record(
    event: &AuthorityEvent,
    principal: rtk_types::PrincipalId,
    access: &AuthorityAccess,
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
        _ => false,
    }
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
        let allowed = crate::space::run_compute(shared, move || {
            Ok(authority_record(&event, principal, &access))
        })
        .await?;
        if !allowed {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
    }
    if encode(&submit.event)?.len() > MAX_EVENT_BYTES {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    let scope = Scope::Principal(principal);
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let lease = crate::authority::scope_lease(shared, scope).await?;
    let now = shared.now();
    let outcome = shared
        .journals
        .commit_authority_data(
            lease,
            &submit.event,
            submit.event.dedup_key()?,
            crate::journal::AuthorityData {
                sequenced_at: Some(now),
                ..Default::default()
            },
            |_| Box::pin(async { Ok(()) }),
        )
        .await?;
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
        receipt: receipt(shared, principal, position, &submit.event, sequenced_at)?,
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
) -> BrokerResult<Vec<JoinEvidence>>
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
    Ok((roster.members.values())
        .filter(|entry| entry.principal == principal)
        .filter_map(crate::wire::RosterEntry::evidence)
        .take(EVIDENCE)
        .collect())
}

/// Whether this broker homes `principal`, and so holds its identity journal (§18.1). A broker
/// without peers homes every principal it serves; with peers, one homes the principals its KT
/// holds of the orgs no peer homes.
async fn journal_homed_here<P, J>(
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
        Ok(kt.entry(principal).is_some_and(|entry| {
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
    evidence: Vec<JoinEvidence>,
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

/// Where this broker stores the peers that showed it a device of `principal` homed here
/// consented to join `space`.
fn remote_space_key(space: rtk_types::SpaceId) -> rtk_proto::DedupKey {
    crate::wire::state_key("remote-space", space.as_bytes())
}

/// Whether `evidence` shows that a device of `principal` consented to join `space` (§4.3): a
/// join-consent for `space` signed with the key of a device certificate of the principal that
/// its KT entry here lists, as this broker authenticates the principal's devices. A consent is
/// signed by the device itself before any commit or Welcome exists, so a peer cannot make one
/// up for a space the principal never agreed to join.
async fn consented<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    space: rtk_types::SpaceId,
    mut evidence: Vec<JoinEvidence>,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    evidence.truncate(EVIDENCE);
    let kt = shared.kt.clone();
    crate::space::run_compute(shared, move || {
        let Some(entry) = kt.entry(principal) else {
            return Ok(false);
        };
        Ok(evidence.iter().any(|evidence| {
            // The entry lists only the principal's own devices (`publish_kt`).
            let device = &evidence.certificate.statement;
            entry.devices.contains(device)
                && evidence
                    .consent
                    .verify(&device.device_key)
                    .is_ok_and(|consent| consent.space == space)
        }))
    })
    .await
}

/// Remember, durably, that `peer` showed that a device of `principal`, homed here, consented to
/// join `space` ([`consented`]): the peer keeps reading the principal's journal through the
/// space after the principal removes that device or rotates its key.
async fn note_remote_space<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    space: rtk_types::SpaceId,
    peer: rtk_proto::BrokerId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Principal(principal);
    let lock = shared.scope_lock(scope);
    let _guard = lock.lock().await;
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    let mut peers: Vec<rtk_proto::BrokerId> = tx
        .get(remote_space_key(space))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default();
    if !peers.contains(&peer) {
        peers.push(peer);
        peers.sort();
        tx.put(remote_space_key(space), rtk_codec::to_vec(&peers)?)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

/// A page of the journal of `principal`, when this broker homes it, for `peer`, which sequences
/// `space`, a space the principal and a member share. Only when `peer` showed, with this read
/// (`evidence`) or an earlier one, that a device of the principal consented to join `space`
/// ([`consented`]) does this broker take the peer's word for its roster; any other read gets
/// the uniform `not-found` (§18.2), whatever the space and reader it names.
pub(crate) async fn homed_page<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    after: u64,
    space: rtk_types::SpaceId,
    peer: rtk_proto::BrokerId,
    evidence: Vec<JoinEvidence>,
) -> BrokerResult<Option<IdentityLog>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let reached = shared
        .journals
        .primary
        .state(
            JournalKind::Authority,
            Scope::Principal(principal),
            remote_space_key(space),
        )
        .await?
        .map(|bytes| decode::<Vec<rtk_proto::BrokerId>>(&bytes))
        .transpose()?
        .is_some_and(|peers| peers.contains(&peer));
    if !reached {
        if !consented(shared, principal, space, evidence).await? {
            return Err(BrokerError::not_found());
        }
        note_remote_space(shared, principal, space, peer).await?;
    }
    if !journal_homed_here(shared, principal).await? {
        return Ok(None);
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
                let evidence = co_member(shared, caller, space, read.principal).await?;
                if !journal_homed_here(shared, read.principal).await? {
                    return from_home(shared, &read, space, caller.principal, evidence).await;
                }
            }
            (None, None) => return Err(BrokerError::not_found()),
        }
    }
    page(shared, read.principal, read.after).await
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
    if after < head.position {
        let page = shared
            .journals
            .authority
            .read_from(scope, after.saturating_add(1), LOG_PAGE)
            .await?;
        for entry in page {
            if entry.position() > head.position {
                break;
            }
            through = entry.position();
            // Certified enrollment status records are a different journal payload.
            if decode::<crate::wire::PrincipalStatusSubmit>(entry.body()).is_ok() {
                continue;
            }
            let (event, data) = crate::journal::authority_record(entry.body())?;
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
    let anchor = shared
        .anchor(publication.org)
        .cloned()
        .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))?;
    let signed = publish.publication.clone();
    crate::space::run_compute(shared, move || {
        let root = rtk_identity::OrgRoot::new(anchor.org, anchor.root);
        if anchor.authorities.iter().any(|authority| {
            authority.verify(&root, now).is_ok() && signed.verify(&authority.key).is_ok()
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
    let kt = shared.kt.clone();
    let (head, digest) = crate::space::run_compute(shared, move || {
        kt.publish(
            publication.org,
            publication.previous,
            publication.entry.clone(),
            now,
        )
    })
    .await?;
    tracing::info!(%principal, size = head.size, "identity authority KT publication");
    Ok(KtPublished {
        size: head.size,
        root: head.root,
        entry: digest,
    })
}
