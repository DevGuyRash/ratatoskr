//! Principal-scoped authority events: revocations (§4.7), broker-enforced consent filters
//! (§12.9), and principal listing with its directory card (§13.1, §13.9). Space-scoped ones
//! (policy generations, burns) run in the space's actor.
//!
//! Each scope's events are processed serially (INV-JNL-9) under the scope's lease, committed
//! journal-first, and only then acknowledged and enforced: a revocation ends the revoked
//! sessions after its append is durable and applied (ID-4.7-REVOKE), never before.

use std::sync::Arc;

use rtk_env::log::{Step, note};
use rtk_proto::{AuthorityEvent, CardSubject, RevocationTarget, Scope, VisibilityTarget};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore, SequencerLease};
use rtk_types::{Discoverability, DurationMs, Generation, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::context::{Caller, Shared};
use crate::error::{BrokerError, BrokerResult};
use crate::federation::{PeerMessage, Priority};
use crate::journal::{card_key, visibility_key};
use crate::session::Sessions;
use crate::wire::{
    AuthorityAck, CardAck, CardState, CardUnlist, ConsentFilterSubmit, RevokeSubmit, decode, encode,
};

/// This broker's lease on a non-space scope, acquiring it (and fencing the authority journal) on
/// first use.
pub(crate) async fn scope_lease<P, J>(
    shared: &Shared<P, J>,
    scope: Scope,
) -> BrokerResult<SequencerLease>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Some(lease) = shared.leases.held(scope) {
        return Ok(lease);
    }
    let fenced = shared.journals.authority.head(scope).await?.generation;
    if scope == crate::tenure::scope(&shared.keys)? {
        crate::tenure::require_last(&shared.state_directory, fenced)?;
    }
    take(shared, scope, fenced).await.map(|(lease, _)| lease)
}

/// Acquire `scope` above `fenced` and fence the authority journal.
pub(crate) async fn take<P, J>(
    shared: &Shared<P, J>,
    scope: Scope,
    fenced: Generation,
) -> BrokerResult<(SequencerLease, Option<rtk_proto::JournalHead>)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let lease = shared.leases.acquire(scope, fenced).await?;
    fence(shared, scope, lease).await
}

async fn fence<P, J>(
    shared: &Shared<P, J>,
    scope: Scope,
    lease: SequencerLease,
) -> BrokerResult<(SequencerLease, Option<rtk_proto::JournalHead>)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let own_tenure = scope == crate::tenure::scope(&shared.keys)?;
    if own_tenure && let Err(error) = crate::tenure::note(&shared.state_directory, lease.generation)
    {
        shared.leases.release(scope);
        return Err(error);
    }
    if own_tenure {
        crate::mirror::boundary("generation_file")?;
    }
    match shared
        .journals
        .authority
        .advance_with_head(scope, lease.generation, lease.holder)
        .await
    {
        Ok(head) => {
            if own_tenure {
                note!(
                    Info,
                    Step::Journal,
                    "authority journal accepted this server's generation",
                    generation = lease.generation
                );
            }
            Ok((lease, head))
        }
        Err(error) => {
            // A lease the journal does not know would be fenced at every later append.
            shared.leases.release(scope);
            Err(error.into())
        }
    }
}

pub(crate) fn ack(outcome: &rtk_store::AppendOutcome) -> AuthorityAck {
    match outcome {
        rtk_store::AppendOutcome::Committed(head) => AuthorityAck {
            position: head.position,
            deduplicated: false,
        },
        rtk_store::AppendOutcome::Deduplicated(entry) => AuthorityAck {
            position: entry.position(),
            deduplicated: true,
        },
    }
}

pub(crate) fn principal_status_key(org: rtk_types::OrgId) -> rtk_proto::DedupKey {
    crate::wire::state_key("principal-status", org.as_bytes())
}

/// Journal what the authority beside this broker says of a principal's probation, unless that is
/// known.
pub(crate) async fn later_status<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    status: rtk_proto::Signed<crate::wire::PrincipalStatus>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let said = &status.statement;
    let held = shared
        .journals
        .authority_state(
            Scope::Principal(said.principal),
            principal_status_key(said.org),
        )
        .await?
        .map(|bytes| decode::<rtk_proto::Signed<crate::wire::PrincipalStatus>>(&bytes))
        .transpose()?;
    if held.is_none_or(|held| held.statement.version < said.version) {
        principal_status(
            shared,
            sessions,
            crate::wire::PrincipalStatusSubmit { status },
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn principal_status<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    submit: crate::wire::PrincipalStatusSubmit,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let status = &submit.status.statement;
    // A foreign principal's probation comes with its authenticated home session.
    if crate::identity_admission::Vouched::abroad(shared, status.org) {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    let now = shared.now();
    if status.version == 0 || status.issued_at > now {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    let trust = crate::org_root::trust(shared, status.org).await?;
    let checked = submit.status.clone();
    crate::space::run_compute(shared, move || {
        let (root, authorities) = trust.current()?;
        if authorities.iter().any(|authority| {
            authority.verify(root, now).is_ok()
                && authority.issued_at <= checked.statement.issued_at
                && checked.verify(&authority.key).is_ok()
        }) {
            Ok(())
        } else {
            Err(BrokerError::refused(Outcome::SignatureInvalid))
        }
    })
    .await?;
    let principal = status.principal;
    let (scope, revoked) =
        crate::journal::revocation_state(&RevocationTarget::Principal(principal));
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    // Whoever was expelled is never taken off probation.
    if !status.probationary
        && shared
            .journals
            .authority_state(scope, revoked)
            .await?
            .is_some()
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let lease = scope_lease(shared, scope).await?;
    let key = rtk_proto::DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.broker.principal-status",
        &submit,
    )?);
    let checked = submit.status.clone();
    let result = shared
        .journals
        .commit_authority_body(lease, scope, key, encode(&submit)?, move |tx| {
            Box::pin(async move {
                use rtk_store::ApplyTxn;
                let previous = tx.get(principal_status_key(checked.statement.org)).await?;
                let current = previous
                    .map(|bytes| {
                        rtk_codec::from_slice::<rtk_proto::Signed<crate::wire::PrincipalStatus>>(
                            &bytes,
                        )
                    })
                    .transpose()
                    .map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?;
                if current.is_some_and(|old| {
                    old != checked && old.statement.version >= checked.statement.version
                }) {
                    return Err(rtk_store::StoreError::Refused(Outcome::PolicyInputStale));
                }
                Ok(())
            })
        })
        .await?;
    let ack = ack(&result);
    if !ack.deduplicated {
        // The reason also answers the request that is under way, which its space may still finish.
        shared.hub.close_all(
            sessions.devices_of(principal),
            &Outcome::OutcomeUnknown { reason: None },
        );
    }
    Ok(ack)
}

/// Revoke a device or the whole principal. A principal's own device may revoke another of its
/// devices or the principal; the org's identity authority revokes through its own service. The
/// device that holds the principal's controllers is removed only on `ground`: whoever can use the
/// key of another device could otherwise take away the one its person decides on (§4.6, §20.1).
pub(crate) async fn revoke<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    caller: &Caller,
    decided: crate::wire::DecidedRemoval,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let crate::wire::DecidedRemoval {
        revocation: submit,
        ground,
        removal,
    } = decided;
    let principal = match &submit.target {
        RevocationTarget::Device { principal, .. }
        | RevocationTarget::ExternalBinding { principal, .. }
        | RevocationTarget::Principal(principal) => *principal,
        RevocationTarget::Secret { .. } | RevocationTarget::SecretThrough { .. } => {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
    };
    if principal != caller.principal {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let removed = removal
        .map(|removal| {
            let target = RevocationTarget::Device {
                principal: removal.statement.principal,
                device: removal.statement.device,
            };
            if target != submit.target
                || removal.statement.ground != ground
                || removal.verify(&caller.key).is_err()
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::DeviceSet(
                rtk_identity::DeviceSetChange::Removed {
                    removal,
                    signer: caller.key,
                },
            ))
            .to_authority()
            .map_err(|_| BrokerError::refused(Outcome::Malformed))
        })
        .transpose()?;
    let lock = shared.scope_lock(Scope::Principal(principal));
    let _serial = lock.lock().await;
    let lease = scope_lease(shared, Scope::Principal(principal)).await?;
    may_revoke(shared, caller, &submit.target, ground).await?;
    // The members put the device out on what the caller signed, and the entry revokes it too. So it
    // comes first: wherever this stops, no device is barred here that stays in the spaces.
    if let Some(removed) = removed {
        in_time(shared, submit.requested_at)?;
        let revokes = Some(caller.credential.clone());
        crate::identity::journal_locked(shared, principal, &removed, revokes, lease).await?;
    }
    commit_revocation_locked(shared, sessions, &caller.credential, submit, lease).await
}

/// Refuse a request made at a time outside the replay window.
fn in_time<P, J>(shared: &Shared<P, J>, requested_at: rtk_types::Timestamp) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let now = shared.now();
    let skew = if requested_at > now {
        requested_at.saturating_since(now)
    } else {
        now.saturating_since(requested_at)
    };
    if skew.as_millis() > shared.limits.replay_window_ms {
        // A request time outside the window would let a stale retry append a second event.
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    Ok(())
}

/// Refuse the revocation of `target`, of the caller's own principal, where the caller may not decide
/// it. Whoever asks holds the lock of the principal's scope and commits under it: an objection or
/// another removal that is journaled first counts.
pub(crate) async fn may_revoke<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    target: &RevocationTarget,
    ground: Option<crate::wire::RemovalGround>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let principal = caller.principal;
    if shared
        .revoked_in(principal, caller.device, Some(caller.org))
        .await?
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    // From an objection on, whom the recovery brought removes nobody.
    let recoveries = crate::identity::recoveries(shared, principal).await?;
    if recoveries.contested(caller.device) {
        note!(
            Warn,
            Step::Broker,
            "an objection bars removal by the recovered device",
            principal,
            outcome = Outcome::PolicyDenied
        );
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    if let RevocationTarget::Device { device, .. } = target {
        removal_decided(
            shared,
            principal,
            *device,
            caller.device,
            ground,
            recoveries,
        )
        .await?;
    }
    Ok(())
}

/// Refuse to remove `device` of `principal` for `caller` where it holds the controllers in force and
/// nobody who may decide that did.
async fn removal_decided<P, J>(
    shared: &Arc<Shared<P, J>>,
    principal: rtk_types::PrincipalId,
    device: rtk_types::DeviceId,
    caller: rtk_types::DeviceId,
    ground: Option<crate::wire::RemovalGround>,
    recoveries: crate::identity::Recoveries,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use crate::wire::RemovalGround;
    let Some(entry) = crate::kt::held(shared, principal).await? else {
        return Ok(());
    };
    let Some(set) = entry.controller_set else {
        return Ok(());
    };
    let Some(certificate) = entry
        .devices
        .iter()
        .find(|held| held.device == device)
        .cloned()
    else {
        return Ok(());
    };
    let deciding = entry
        .attributes
        .contains(&rtk_kt::KtAttribute::DecidingDevice(device));
    let standings = crate::identity::standings(shared, principal).await?;
    let clock = shared.clone();
    let devices: Vec<_> = entry.devices.iter().map(|held| held.device).collect();
    crate::space::run_compute(shared, move || {
        let mut records = rtk_identity::CustodyRecords::default();
        for signed in &standings {
            if devices.contains(&signed.statement.device)
                && let Some(standing) = recoveries.standing(signed, principal)
            {
                records.state(standing.clone());
            }
        }
        if !deciding && !records.holds_controllers(device, &set) {
            return Ok(());
        }
        let decided = match &ground {
            None => false,
            // The daemon the principal began on states itself before it lets any device in, so no
            // later one gets in front of it. Certificates do not tell: a rotated key is admitted
            // by its own device, and a recovered device by the recovery signer.
            Some(RemovalGround::Administrator) => standings
                .first()
                .is_some_and(|first| first.statement.device == caller),
            Some(RemovalGround::RecoveryCode) => {
                recoveries.through(caller).is_none() && recoveries.settled.contains(&device)
            }
            Some(ground @ RemovalGround::Confirmed { .. }) => {
                ground.confirms(principal, device, &certificate.device_key, clock.now())
            }
        };
        if decided {
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Admission,
                "controller device removal authorized",
                principal,
                device
            );
            Ok(())
        } else {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Admission,
                "controller device removal lacks a live decision",
                principal,
                device
            );
            Err(BrokerError::refused(Outcome::SeparationRequired))
        }
    })
    .await
}

/// Expel a principal on the word of the identity authority that certified it (§4.1, §4.7): its
/// sessions end, nothing it sends is taken, and it is certified no more.
pub(crate) async fn revoke_member<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    submit: crate::wire::MemberRevoke,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let principal = submit.expulsion.statement.principal;
    crate::identity::authority_access(shared, &submit.access, principal).await?;
    if submit.expulsion.statement.device.is_some() {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let word = rtk_identity::IdentityRecord::Expulsion {
        expulsion: submit.expulsion,
        authority: submit.access.authority,
    };
    let org = submit.credential.statement.org;
    let ack = expel(shared, sessions, principal, (submit.credential, word)).await?;
    if let Some(mut entry) = crate::kt::held(shared, principal).await?
        && (!entry.devices.is_empty() || !entry.custodian_keys.is_empty())
    {
        let previous = crate::wire::kt_entry_digest(&entry)?;
        entry.devices.clear();
        entry.custodian_keys.clear();
        crate::kt::publish(
            shared,
            crate::kt::Replaces::Exactly(org, Some(previous)),
            rtk_kt::LookupIdentifier::Principal(principal),
            entry,
            shared.now(),
        )
        .await?;
    }
    Ok(ack)
}

/// One journal entry is both the revocation and the signed decision that members read (§4.7).
pub(crate) async fn expel<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    principal: rtk_types::PrincipalId,
    (credential, word): crate::router::Expelled,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let rtk_identity::IdentityRecord::Expulsion {
        expulsion,
        authority,
    } = &word
    else {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    };
    let org = credential.statement.org;
    let trust = crate::org_root::trust(shared, org).await?;
    let (root, _) = trust.current()?;
    rtk_identity::Expulsion::verify(expulsion, authority, root, shared.now())
        .map_err(|_| BrokerError::refused(Outcome::SignatureInvalid))?;
    let verified =
        crate::session::verify_credential(shared, &credential, credential.statement.issued_at)
            .await?;
    if verified.principal_id != principal || expulsion.statement.principal != principal {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let target = expulsion.statement.target();
    let event = rtk_identity::IdentityEvent::Record(word)
        .to_authority()
        .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
    let scope = Scope::Principal(principal);
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    // A member's broker can renew an ordinary lease forever. Once the
    // authority signature and principal are verified, take the next generation
    // immediately. The old holder's in-flight decisions then fail at append.
    let lease = if let Some(lease) = shared.leases.held(scope) {
        lease
    } else {
        let generation = shared.journals.authority.head(scope).await?.generation;
        let next = shared.leases.acquire_for(scope, generation, true).await?;
        fence(shared, scope, next).await?.0
    };
    note!(
        Info,
        Step::Broker,
        "verified expulsion holds the principal journal fence",
        principal,
        generation = lease.generation
    );
    let deduplicated = shared.journals.holds(scope, event.dedup_key()?).await?;
    let receipt =
        crate::identity::journal_locked(shared, principal, &event, Some(credential.clone()), lease)
            .await?;
    // The same word may already be present as a plain identity submission. Deduplication then kept that entry without its revocation projection.
    let (_, key) = crate::journal::revocation_state(&target);
    if shared.journals.authority_state(scope, key).await?.is_none() {
        let mut id = [0; 16];
        id.copy_from_slice(&event.dedup_key()?.0[..16]);
        return commit_revocation_locked(
            shared,
            sessions,
            &credential,
            RevokeSubmit {
                id: rtk_proto::RevocationId::from_bytes(id),
                target,
                compromised_since: None,
                requested_at: shared.now(),
            },
            lease,
        )
        .await;
    }
    enforce(shared, sessions, &target);
    relist(shared, principal).await;
    Ok(AuthorityAck {
        position: receipt.receipt.statement.position,
        deduplicated,
    })
}

/// Keep the certificate alongside the credential while the issuer is still
/// installed. A partner can lose that pin before the first replay (§18.6).
pub(crate) async fn revocation_issuer<P, J>(
    shared: &Shared<P, J>,
    credential: &rtk_proto::Signed<rtk_proto::PrincipalCredential>,
) -> BrokerResult<Option<Box<rtk_identity::IdentityAuthorityKeyCertificate>>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if shared.anchor(credential.statement.org).is_none() {
        return Ok(None);
    }
    let trust = crate::org_root::trust(shared, credential.statement.org).await?;
    let credential = credential.clone();
    crate::space::run_compute(shared, move || {
        Ok(trust
            .authorities()
            .iter()
            .find(|cert| {
                cert.issued_at <= credential.statement.issued_at
                    && credential.statement.issued_at < cert.expiry
                    && credential.verify(&cert.key).is_ok()
            })
            .cloned()
            .map(Box::new))
    })
    .await
}

/// Commit and enforce a revocation, for a caller that holds the lock of its scope.
async fn commit_revocation_locked<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    credential: &rtk_proto::Signed<rtk_proto::PrincipalCredential>,
    submit: RevokeSubmit,
    lease: SequencerLease,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    in_time(shared, submit.requested_at)?;
    let event = AuthorityEvent::Revocation {
        id: submit.id,
        target: submit.target.clone(),
        compromised_since: submit.compromised_since,
        at: submit.requested_at,
    };

    let outcome = shared
        .journals
        .commit_authority_data(
            lease,
            &event,
            event.dedup_key()?,
            crate::journal::AuthorityData {
                issuer: revocation_issuer(shared, credential).await?,
                credential: Some(credential.clone()),
                ..Default::default()
            },
            |_| Box::pin(async { Ok(()) }),
        )
        .await?;
    // Committed and applied: now enforce. Its sessions end and its sends are denied until the
    // members' MLS Removes land; then every peer hears of it ahead of other traffic (§18.6).
    enforce(shared, sessions, &submit.target);
    if let RevocationTarget::Principal(principal) = submit.target {
        relist(shared, principal).await;
    }
    if let Some(federation) = &shared.federation {
        federation.confirmed_revocation();
    }
    note!(
        Info,
        Step::Broker,
        "revocation committed and enforced under the generation that checked it",
        generation = lease.generation
    );
    Ok(ack(&outcome))
}

/// The state key of the credential of the principal a scope's authority events are about
/// (which names its org).
pub(crate) fn credential_key() -> rtk_proto::DedupKey {
    crate::wire::state_key("credential", &[])
}

/// Enforce a committed revocation: the revoked device's (or principal's) sessions end, proxied
/// ones included, and its later requests are refused.
fn enforce<P, J>(shared: &Arc<Shared<P, J>>, sessions: &Sessions, target: &RevocationTarget)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let devices = match target {
        RevocationTarget::Device { principal, device } => {
            return end_device(shared, *principal, *device);
        }
        RevocationTarget::Principal(principal) => {
            shared
                .revoked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((*principal, None));
            sessions.devices_of(*principal)
        }
        RevocationTarget::Secret { .. }
        | RevocationTarget::SecretThrough { .. }
        | RevocationTarget::ExternalBinding { .. } => Vec::new(),
    };
    shared.hub.close_all(devices, &Outcome::PolicyDenied);
}

/// End the sessions of a revoked device, and refuse its later requests.
pub(crate) fn end_device<P, J>(
    shared: &Shared<P, J>,
    principal: rtk_types::PrincipalId,
    device: rtk_types::DeviceId,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared
        .revoked
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((principal, Some(device)));
    shared
        .hub
        .close_all([(principal, device)], &Outcome::PolicyDenied);
}

/// What became of a peer's revocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Foreign {
    /// In force here, or of a kind that is not kept here.
    Applied,
    /// It can never take effect, whatever this broker learns.
    Ignored,
    /// No authority key held here proves the credential it came with. One learned later may.
    Unproven,
    /// An authority key held here proves it, which is final: [`apply_foreign`] follows, and needs no
    /// proof again, though the key may be gone by then.
    Proven,
}

/// Judge a peer's revocation of a principal it homes (§18.6). The principal's credential, verified
/// under its org's pinned root, shows which org it belongs to (the caller checked the peer homes
/// that org).
pub(crate) async fn prove_foreign<P, J>(
    shared: &Shared<P, J>,
    credential: &rtk_proto::Signed<rtk_proto::PrincipalCredential>,
    event: &AuthorityEvent,
    issuer: Option<&rtk_identity::IdentityAuthorityKeyCertificate>,
) -> BrokerResult<Foreign>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let AuthorityEvent::Revocation { target, .. } = event else {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    };
    let principal = match target {
        RevocationTarget::Device { principal, .. }
        | RevocationTarget::ExternalBinding { principal, .. }
        | RevocationTarget::Principal(principal) => *principal,
        // An unscoped peer broadcast cannot speak for a space sequencer. Secret ends travel as
        // signed deliveries to that space's members. What follows it on the link still counts.
        RevocationTarget::Secret { .. } | RevocationTarget::SecretThrough { .. } => {
            note!(
                Refused,
                Step::Admission,
                "a peer broadcast the end of a secret, which only that space's own server may tell; ignored",
                outcome = Outcome::PolicyDenied
            );
            return Ok(Foreign::Ignored);
        }
    };
    // The credential shows whose principal it is, as of its issuance: a revocation only takes
    // authority away, so one of a principal whose credential has since expired still applies.
    let verified = match crate::session::verify_credential(
        shared,
        credential,
        credential.statement.issued_at,
    )
    .await
    {
        Ok(verified) => verified,
        // No key signed it that this broker holds for the org, or the org's root is declared
        // compromised and vouches for nothing until the operator pins another.
        Err(BrokerError::Refused(Outcome::NotAdmitted | Outcome::PolicyInputStale)) => {
            let trust = crate::org_root::trust(shared, credential.statement.org).await?;
            let issuer = issuer.cloned();
            let signed = credential.clone();
            let proven = crate::space::run_compute(shared, move || {
                let issued = signed.statement.issued_at;
                let verifies = |root: &rtk_identity::OrgRoot,
                                    certificate: &rtk_identity::IdentityAuthorityKeyCertificate| {

                        rtk_identity::verify_principal_credential(&signed,certificate,root,issued)
                            .is_ok_and(|verified| verified.principal_id == principal)
                    };
                Ok(trust.current().is_ok_and(|(current, _)| {
                    issuer.as_ref().is_some_and(|cert| verifies(current, cert))
                        || trust.revocation_roots(issued).any(|earlier| {
                            earlier
                                .authorities()
                                .chain(issuer.iter())
                                .any(|cert| verifies(earlier, cert))
                        })
                }))
            })
            .await?;
            if proven {
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Admission,
                    "verified a partner revocation against the issuer history from the pinned root",
                    principal
                );
                return Ok(Foreign::Proven);
            }
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Admission,
                "partner credential lacks an issuer under the pinned root or a verified earlier root",
                principal
            );
            // A repeat of one in force needs no proof again: the key that gave it may be gone.
            let known = shared.journals.applied(event.scope(), event.dedup_key()?);
            return Ok(if known.await? {
                Foreign::Applied
            } else {
                Foreign::Unproven
            });
        }
        Err(error) => return Err(error),
    };
    if verified.principal_id != principal {
        note!(
            Refused,
            Step::Admission,
            "a peer's revocation came with somebody else's credential; ignored",
            principal,
            credential = verified.principal_id
        );
        return Ok(Foreign::Ignored);
    }
    Ok(Foreign::Proven)
}

/// Apply a peer's revocation that some node of this deployment found [`Foreign::Proven`]. It is
/// committed journal-first to this broker's own authority journal (deduplicated by the event, so a
/// repeat after a partition is a no-op), then enforced here like a local one. `false` where another
/// node holds the lease of its scope and has not applied it.
pub(crate) async fn apply_foreign<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    entry: &crate::unproven::ForeignRevocation,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let credential = entry.credential.as_ref();
    let event = entry.event.as_ref();
    let AuthorityEvent::Revocation { target, .. } = event else {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    };
    let scope = event.scope();
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let key = event.dedup_key()?;
    let committed = async {
        let lease = scope_lease(shared, scope).await?;
        // Even a deduplicated append can apply a missing journal suffix.
        // Skip the barrier only for a withdrawal already in force.
        let before = shared
            .journals
            .primary
            .applied_head(rtk_store::JournalKind::Authority, scope)
            .await?;
        let data = crate::journal::AuthorityData {
            issuer: entry.issuer.clone(),
            credential: Some(credential.clone()),
            ..Default::default()
        };
        let outcome = shared
            .journals
            .commit_authority_data(lease, event, key, data, |_| Box::pin(async { Ok(()) }))
            .await?;
        Ok(ack(&outcome).position > before.position)
    }
    .await;
    let confirm = match committed {
        // Another node writes this scope. It may have applied the same entry.
        Err(BrokerError::Refused(Outcome::Fenced)) => {
            if !shared.journals.applied(scope, key).await? {
                return Ok(false);
            }
            true
        }
        Ok(advanced) => advanced,
        Err(error) => return Err(error),
    };
    enforce(shared, sessions, target);
    if confirm && let Some(federation) = &shared.federation {
        federation.confirmed_revocation();
    }
    note!(
        Info,
        Step::Admission,
        "a peer's revocation applied and enforced",
        principal = entry.credential.statement.principal_id,
        advanced = confirm
    );
    Ok(true)
}

/// Project the same journal fact into a feed page and a member notice.
/// Only the issuer authenticated at commit can be named by either.
pub(crate) fn secret_end(
    scope: Scope,
    target: RevocationTarget,
    data: &crate::journal::AuthorityData,
) -> Option<crate::endpoint_feeds::RevokedSecret> {
    let (space, handle, through) = match target {
        RevocationTarget::Secret { space, handle } => (space, handle, None),
        RevocationTarget::SecretThrough {
            space,
            handle,
            through,
        } => (space, handle, Some(through)),
        _ => return None,
    };
    let issuer = data.credential.as_ref()?.statement.principal_id;
    (scope == Scope::Space(space)).then_some(crate::endpoint_feeds::RevokedSecret {
        space,
        handle,
        issuer,
        through,
    })
}

/// A secret revocation runs in the space actor. Whoever is in the space may have one journaled
/// there with their name on it; whether it ends anything is for each holder to judge, who alone
/// can read whose secret it is ([`crate::endpoint_feeds::RevokedSecret`]). The
/// sequencer delivers its signed notice to members on both sides of a link.
pub(crate) async fn commit_secret<P, J>(
    shared: &Arc<Shared<P, J>>,
    lease: SequencerLease,
    credential: &rtk_proto::Signed<rtk_proto::PrincipalCredential>,
    event: AuthorityEvent,
    notice: Option<crate::journal::NoticeSlot>,
    earlier: Vec<crate::journal::Placed>,
) -> BrokerResult<crate::wire::SecretRevocationAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let AuthorityEvent::Revocation {
        target:
            event_target @ (RevocationTarget::Secret { space, handle }
            | RevocationTarget::SecretThrough { space, handle, .. }),
        ..
    } = &event
    else {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    };
    let issuer =
        crate::session::verify_credential(shared, credential, credential.statement.issued_at)
            .await?;
    if let Some(service) = &shared.secret_revocations {
        tokio::select! {
            result = tokio::time::timeout(std::time::Duration::from_millis(shared.limits.idle_timeout_ms), service.authorize(issuer.principal_id, *space, *handle)) => {
                result.map_err(|_| BrokerError::refused(Outcome::PolicyInputStale))??;
            }
            () = shared.cancel.cancelled() => return Err(BrokerError::refused(Outcome::TargetUnavailable)),
        }
    } else {
        let roster = shared
            .journals
            .primary
            .read_register(*space, crate::space::roster_key())
            .await?
            .ok_or_else(BrokerError::not_found)?;
        let roster: crate::wire::Roster = decode(&roster)?;
        if roster.devices_of(issuer.principal_id).next().is_none() {
            return Ok(crate::wire::SecretRevocationAck::NoneOfYours);
        }
    }
    if shared.leases.held(Scope::Space(*space)) != Some(lease) {
        return Err(BrokerError::refused(Outcome::Fenced));
    }
    let outcome = shared
        .journals
        .commit_authority_data(
            lease,
            &event,
            // An end is permanent. A retry (also from another device) has a
            // fresh request ID, but the same authenticated issuer and scope.
            rtk_proto::DedupKey(rtk_proto::tagged_digest(
                "ratatoskr.secret.revocation/1",
                &(issuer.principal_id, &event_target),
            )?),
            crate::journal::AuthorityData {
                credential: Some(credential.clone()),
                // While closed there is no slot, but the decision already
                // has a time. A later restore must not date it anew.
                sequenced_at: notice.is_none().then(|| shared.now()),
                notice,
                earlier,
                ..Default::default()
            },
            move |tx| {
                Box::pin(async move {
                    crate::journal::notice_state(tx, notice.map(|slot| slot.seq)).await?;
                    Ok(())
                })
            },
        )
        .await?;
    Ok(crate::wire::SecretRevocationAck::Committed {
        position: ack(&outcome).position,
    })
}

/// Translate exactly the journal record that was applied, for both replay and live delivery.
async fn announcement<P, J>(
    shared: &Arc<Shared<P, J>>,
    excluded: &std::collections::BTreeSet<rtk_types::OrgId>,
    entry: &rtk_proto::JournalEntry,
) -> BrokerResult<Option<PeerMessage>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = entry.scope();
    let Some((event, data)) = crate::journal::recorded_event(entry.body())? else {
        return Ok(None);
    };
    // A journaled removal that has the credential with it is itself the revocation.
    let event = if data.credential.is_some() {
        crate::journal::identity_revocation(&event)?.unwrap_or(event)
    } else {
        event
    };
    let AuthorityEvent::Revocation { target, .. } = &event else {
        return Ok(None);
    };
    // Replayed ahead of content on the member cursor, never disclosed to every peer in a principal
    // replay batch.
    if matches!(
        target,
        RevocationTarget::Secret { .. } | RevocationTarget::SecretThrough { .. }
    ) {
        return Ok(None);
    }
    let credential = match data.credential {
        Some(credential) => credential,
        None => {
            let bytes = timely(shared.journals.authority_state(scope, credential_key()))
                .await?
                .ok_or_else(|| BrokerError::refused(Outcome::PolicyInputStale))?;
            decode(&bytes)?
        }
    };
    if excluded.contains(&credential.statement.org) {
        return Ok(None);
    }
    let issuer = match data.issuer {
        Some(cert) => Some(cert),
        None => timely(revocation_issuer(shared, &credential)).await?,
    };
    Ok(Some(PeerMessage::Authority {
        issuer,
        route: crate::federation::Route::new(shared.broker_id(), event.dedup_key()?.0),
        credential: Box::new(credential),
        event: Box::new(event),
    }))
}

/// A read that the ordinary traffic of a link waits for. One that takes too long ends the link, and the
/// next one starts with the replay.
pub(crate) async fn timely<T, E: Into<BrokerError>>(
    read: impl Future<Output = Result<T, E>>,
) -> BrokerResult<T> {
    tokio::time::timeout(crate::federation::HEARTBEAT, read)
        .await
        .map_err(|_| BrokerError::Failed("revocation read deadline"))?
        .map_err(Into::into)
}

/// Every revocation this broker holds (of its own principals, and those peers relayed to it)
/// except those of a principal of one of `excluded`, the orgs the receiving peer speaks for,
/// with the principal's credential, resuming each scope after the receiver's applied checkpoint.
/// After the startup barrier, follow this link's cursor in the applied revocation index.
/// A local write increments `confirmed` and wakes the reader. The periodic pass covers other nodes.
pub(crate) async fn replay_revocations<P, J>(
    shared: &Arc<Shared<P, J>>,
    confirmed: &tokio::sync::watch::Sender<u64>,
    excluded: &std::collections::BTreeSet<rtk_types::OrgId>,
    positions: &std::collections::BTreeMap<Scope, (u64, rtk_proto::EntryHash)>,
    lane: &tokio::sync::mpsc::Sender<Priority>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Establish the live cursor *before* taking the per-scope snapshot. An apply
    // racing with replay can appear on both sides. Skip that overlap by position.
    let mut confirmed = confirmed.subscribe();
    let primary = &shared.journals.primary;
    let journal = &shared.journals.authority;
    let tail = async || {
        let newest = timely(primary.revocations(None, 1)).await?;
        Ok::<_, BrokerError>(newest.first().map_or(0, |row| row.0))
    };
    let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
    let send = async |message| {
        lane.send(Priority::Frame(message))
            .await
            .map_err(|_| unavailable())
    };
    let limit = shared.limits.catch_up_page;
    let mut cursor = tail().await?;
    let mut through = std::collections::BTreeMap::new();
    let mut checkpoints = std::collections::BTreeMap::new();
    let mut sent = 0;
    for scope in timely(journal.scopes()).await? {
        if !matches!(scope, Scope::Principal(_)) {
            continue;
        }
        let end = timely(primary.applied_head(rtk_store::JournalKind::Authority, scope))
            .await?
            .position;
        let mut position = 1;
        if let Some(&(applied, hash)) = positions.get(&scope)
            && applied <= end
        {
            let entries = timely(journal.read_from(scope, applied, 1)).await?;
            if entries
                .first()
                .is_some_and(|entry| entry.position() == applied && entry.hash() == hash)
            {
                through.insert(scope, applied);
                position = applied
                    .checked_add(1)
                    .ok_or_else(|| BrokerError::refused(Outcome::Malformed))?;
            }
        }
        while position <= end {
            let entries = timely(journal.read_from(scope, position, limit)).await?;
            let Some(last) = entries.last().map(|entry| entry.position()) else {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            };
            for entry in entries
                .into_iter()
                .take_while(|entry| entry.position() <= end)
            {
                let Some(message) = announcement(shared, excluded, &entry).await? else {
                    continue;
                };
                through.insert(scope, entry.position());
                send(message).await?;
                checkpoints.insert(scope, (entry.position(), entry.hash()));
                sent += 1;
                // One checkpoint transaction per batch of revocations, across scope/page
                // boundaries. Filtered-only pages/scopes contribute neither keys nor writes.
                if sent == limit {
                    send(PeerMessage::AuthorityPosition {
                        positions: std::mem::take(&mut checkpoints),
                    })
                    .await?;
                    sent = 0;
                }
            }
            position = last
                .checked_add(1)
                .ok_or_else(|| BrokerError::refused(Outcome::Malformed))?;
        }
    }
    if !checkpoints.is_empty() {
        send(PeerMessage::AuthorityPosition {
            positions: checkpoints,
        })
        .await?;
    }
    send(PeerMessage::AuthoritySynced).await?;
    loop {
        // Commit precedes confirmation. This tail covers at least this count, even if
        // new rows arrive on every page. A concurrent confirmation wakes the next pass.
        let count = *confirmed.borrow_and_update();
        let end = tail().await?;
        while cursor < end {
            let page = timely(primary.revocations(Some(cursor), limit)).await?;
            if page.is_empty() {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
            let mut positions = std::collections::BTreeMap::new();
            for (id, scope, position) in page {
                cursor = id;
                if through.get(&scope).is_none_or(|&sent| position > sent) {
                    let records = timely(journal.read_from(scope, position, 1)).await?;
                    let entry = records
                        .first()
                        .filter(|entry| entry.position() == position)
                        .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
                    if let Some(message) = announcement(shared, excluded, entry).await? {
                        send(message).await?;
                        positions.insert(scope, (position, entry.hash()));
                    }
                }
                if cursor >= end {
                    break;
                }
            }
            if !positions.is_empty() {
                send(PeerMessage::AuthorityPosition { positions }).await?;
            }
        }
        through.clear();
        lane.send(Priority::Through(count))
            .await
            .map_err(|_| unavailable())?;
        tokio::select! {
            changed = confirmed.changed() => changed.map_err(|_| unavailable())?,
            () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {},
        }
    }
}

/// Publish (or replace) the caller's broker-enforced consent filter: the opted-in coarse rules
/// the broker evaluates for wake ceilings and request dispatch at its boundary.
pub(crate) async fn consent_filter<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    submit: ConsentFilterSubmit,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if submit.projection.manifest.principal != caller.principal
        || submit.projection.manifest.version != submit.version
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let wire = submit.projection.clone();
    let principal = caller.principal;
    let audience = data_encoding::HEXLOWER.encode(shared.broker_id().as_bytes());
    let holder = caller.key.to_bytes();
    shared
        .journals
        .compute()
        .submit(move || {
            rtk_policy::BrokerConsentFilter::from_wire(&wire, principal, &audience, holder)
        })?
        .await??;
    let event = AuthorityEvent::ConsentFilterChange {
        principal: caller.principal,
        version: submit.version,
        filter: encode(&submit.projection)?,
    };
    let scope = event.scope();
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let lease = scope_lease(shared, scope).await?;
    let current: Option<(u64, Vec<u8>)> = shared
        .journals
        .authority_state(scope, crate::journal::consent_filter_key())
        .await?
        .map(|bytes| crate::wire::decode::<(u64, Vec<u8>)>(&bytes))
        .transpose()?;
    if let AuthorityEvent::ConsentFilterChange { filter, .. } = &event
        && current.as_ref().is_some_and(|(version, stored)| {
            submit.version < *version || (submit.version == *version && stored != filter)
        })
    {
        // Each change is a new version; an identical retry is answered by the journal's dedup.
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    let outcome = shared
        .journals
        .commit_authority(lease, &event, |_| Box::pin(async { Ok(()) }))
        .await?;
    Ok(ack(&outcome))
}

/// Take the caller's choice of quiet hours: grants of its wakes are computed from it (§11.2).
pub(crate) async fn quiet_hours<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    submit: crate::wire::QuietHoursSubmit,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // The latest choice stands, so one dated ahead would shut out every later one.
    if submit.hours.is_some_and(|hours| !hours.is_valid())
        || submit.at > shared.now().saturating_add(CLOCK_SKEW)
    {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    let event = AuthorityEvent::QuietHoursChange {
        principal: caller.principal,
        at: submit.at,
        hours: submit.hours,
    };
    let scope = event.scope();
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let lease = scope_lease(shared, scope).await?;
    let current = shared.journals.quiet_hours(caller.principal).await?;
    if current
        .is_some_and(|(at, hours)| submit.at < at || (submit.at == at && submit.hours != hours))
    {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    let held = current.and_then(|(_, hours)| hours);
    if submit.tighten && !rtk_wake::quiet_hours_tighten(held.as_ref(), submit.hours.as_ref()) {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let outcome = shared
        .journals
        .commit_authority(lease, &event, |_| Box::pin(async { Ok(()) }))
        .await?;
    Ok(ack(&outcome))
}

/// How far ahead of the broker a device's clock may run.
const CLOCK_SKEW: DurationMs = DurationMs::from_mins(5);

/// How often a principal's declared availability may change (§13.1).
const AVAILABILITY_CHANGE: DurationMs = DurationMs::from_millis(3_600_000);

/// A principal's stored card and when its availability last changed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredCard {
    pub(crate) card: rtk_proto::Signed<rtk_proto::Card>,
    pub(crate) availability_changed_at: Timestamp,
}

/// The principal's current visibility and stored card. A revoked principal is listed no more: it
/// can't unlist itself, and nobody else edits its card (§13.1, §4.7).
pub(crate) async fn principal_listing<P, J>(
    shared: &Shared<P, J>,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<(Discoverability, Option<StoredCard>)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (scope, revoked) =
        crate::journal::revocation_state(&RevocationTarget::Principal(principal));
    let visibility = match shared
        .journals
        .authority_state(scope, visibility_key())
        .await?
    {
        Some(_)
            if shared
                .journals
                .authority_state(scope, revoked)
                .await?
                .is_some() =>
        {
            Discoverability::Private
        }
        Some(bytes) => decode(&bytes)?,
        None => Discoverability::Private,
    };
    let card = shared
        .journals
        .authority_state(scope, card_key())
        .await?
        .map(|bytes| decode::<StoredCard>(&bytes))
        .transpose()?;
    Ok((visibility, card))
}

/// The deduplication key of a principal's visibility change: the change and the card version
/// it lists or unlists. A retry of one listing or unlisting is recognized; listing again after
/// an unlisting (always under a higher card version) is a new event.
fn visibility_event_key(event: &AuthorityEvent, version: u64) -> BrokerResult<rtk_proto::DedupKey> {
    Ok(rtk_proto::DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.broker.visibility",
        &(event, version),
    )?))
}

/// Show `principal`'s current listing in the directory, from the derived state (nothing while
/// that cannot be read).
async fn relist<P, J>(shared: &Shared<P, J>, principal: rtk_types::PrincipalId)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let card = match principal_listing(shared, principal).await {
        Ok((Discoverability::Listed, Some(stored))) => Some(stored.card),
        _ => None,
    };
    shared
        .directory
        .set(CardSubject::Principal(principal), card);
}

/// The caller's own listing, whether or not the directory shows it.
pub(crate) async fn card_state<P, J>(
    shared: &Shared<P, J>,
    caller: &Caller,
) -> BrokerResult<CardState>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (visibility, stored) = principal_listing(shared, caller.principal).await?;
    Ok(CardState {
        listed: visibility == Discoverability::Listed,
        availability_editable_at: stored.as_ref().map(|stored| {
            stored
                .availability_changed_at
                .saturating_add(AVAILABILITY_CHANGE)
        }),
        card: stored.map(|stored| stored.card),
    })
}

/// Publish the caller's own card, or with `list` unset only edit the card of a listed principal,
/// which never lists it. A first publication (or one after unlisting) lists
/// the principal: not for a probationary identity (§13.3), within the card-creation rate per
/// identity and org, as a visibility change committed journal-first together with the card and its availability history.
/// Every publication needs a higher version than the last (an identical resubmission is a
/// retry), and the declared availability may change at most once an hour, unlisting
/// notwithstanding; nothing on the card tracks whether the agent runs.
pub(crate) async fn publish_card<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    card: rtk_proto::Signed<rtk_proto::Card>,
    list: bool,
) -> BrokerResult<CardAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let statement = &card.statement;
    if statement.subject != CardSubject::Principal(caller.principal)
        || statement.owner != caller.principal
        || statement.version == 0
        || statement.join_mode.is_some()
        || statement.admission_key.is_some()
    {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    card.verify(&caller.key)?;
    let now = shared.now();
    let scope = Scope::Principal(caller.principal);
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    if shared.caller_revoked(caller).await? {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let (visibility, stored) = principal_listing(shared, caller.principal).await?;
    if !list && visibility != Discoverability::Listed {
        return Err(BrokerError::not_found());
    }
    let retry = stored.as_ref().is_some_and(|stored| stored.card == card);
    let availability_changed_at = match &stored {
        Some(stored) if retry => stored.availability_changed_at,
        Some(stored) => {
            if statement.version <= stored.card.statement.version {
                return Err(BrokerError::refused(Outcome::PolicyInputStale));
            }
            if stored.card.statement.availability == statement.availability {
                stored.availability_changed_at
            } else {
                let since = now.saturating_since(stored.availability_changed_at);
                if since < AVAILABILITY_CHANGE {
                    return Err(BrokerError::Overloaded {
                        retry_after: DurationMs::from_millis(
                            AVAILABILITY_CHANGE.as_millis() - since.as_millis(),
                        ),
                    });
                }
                now
            }
        }
        None => now,
    };
    if retry && visibility == Discoverability::Listed {
        return Ok(CardAck {
            version: statement.version,
            position: None,
        });
    }
    let listing = visibility != Discoverability::Listed;
    if listing {
        if caller.probationary {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if !retry {
            shared.charge_card(caller, now)?;
        }
    }
    let event = AuthorityEvent::VisibilityChange {
        target: VisibilityTarget::Principal(caller.principal),
        visibility: Discoverability::Listed,
    };
    let key = visibility_event_key(&event, statement.version)?;
    if listing && shared.journals.holds(scope, key).await? {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    let lease = scope_lease(shared, scope).await?;
    // The card and rate history travel in the same durable append as the listing. An older
    // primary can reconstruct both; an unsuccessful append changes neither.
    let data = crate::journal::AuthorityData {
        card: Some(StoredCard {
            card: card.clone(),
            availability_changed_at,
        }),
        ..Default::default()
    };
    let position = match shared
        .journals
        .commit_authority_data(lease, &event, key, data, |_| Box::pin(async { Ok(()) }))
        .await
    {
        Ok(outcome) => listing.then_some(ack(&outcome).position),
        Err(error) => {
            relist(shared, caller.principal).await;
            return Err(error);
        }
    };
    let version = statement.version;
    shared
        .directory
        .set(CardSubject::Principal(caller.principal), Some(card));
    Ok(CardAck { version, position })
}

/// Unlist the caller's principal: a visibility change committed journal-first; the card leaves
/// the directory for future searches (it cannot un-publish what was already seen, §13.9). The
/// card record stays, with its version and availability history, for the next listing.
pub(crate) async fn unlist<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    submit: CardUnlist,
) -> BrokerResult<CardAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let scope = Scope::Principal(caller.principal);
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let (visibility, stored) = principal_listing(shared, caller.principal).await?;
    let Some(stored) = stored.filter(|_| visibility == Discoverability::Listed) else {
        return Err(BrokerError::not_found());
    };
    if stored.card.statement.version != submit.version {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    let lease = scope_lease(shared, scope).await?;
    let event = AuthorityEvent::VisibilityChange {
        target: VisibilityTarget::Principal(caller.principal),
        visibility: Discoverability::Unlisted,
    };
    let key = visibility_event_key(&event, submit.version)?;
    let committed = shared
        .journals
        .commit_authority_keyed(lease, &event, key, |_| Box::pin(async { Ok(()) }))
        .await;
    let outcome = match committed {
        Ok(outcome) => outcome,
        Err(error) => {
            relist(shared, caller.principal).await;
            return Err(error);
        }
    };
    shared
        .directory
        .set(CardSubject::Principal(caller.principal), None);
    Ok(CardAck {
        version: submit.version,
        position: Some(ack(&outcome).position),
    })
}
