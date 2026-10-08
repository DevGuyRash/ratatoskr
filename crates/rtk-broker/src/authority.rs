//! Principal-scoped authority events: revocations (§4.7), broker-enforced consent filters
//! (§12.9), and principal listing with its directory card (§13.1, §13.9). Space-scoped ones
//! (policy generations, burns) run in the space's actor.
//!
//! Each scope's events are processed serially (INV-JNL-9) under the scope's lease, committed
//! journal-first, and only then acknowledged and enforced: a revocation ends the revoked
//! sessions after its append is durable and applied (ID-4.7-REVOKE), never before.

use std::sync::Arc;

use rtk_proto::{AuthorityEvent, CardSubject, RevocationTarget, Scope, VisibilityTarget};
use rtk_store::{
    ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, SequencerLease,
};
use rtk_types::{Discoverability, DurationMs, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::context::{Caller, Shared};
use crate::error::{BrokerError, BrokerResult};
use crate::journal::{card_key, visibility_key};
use crate::session::Sessions;
use crate::wire::{
    AuthorityAck, CardAck, CardPublish, CardUnlist, ConsentFilterSubmit, RevokeSubmit, decode,
    encode,
};

/// This broker's lease on a non-space scope, acquiring it (and fencing the authority journal) on
/// first use.
async fn scope_lease<P, J>(shared: &Shared<P, J>, scope: Scope) -> BrokerResult<SequencerLease>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Some(lease) = shared.leases.held(scope) {
        return Ok(lease);
    }
    let fenced = shared.journals.authority.head(scope).await?.generation;
    let lease = shared.leases.acquire(scope, fenced).await?;
    shared
        .journals
        .authority
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    Ok(lease)
}

fn ack(outcome: &rtk_store::AppendOutcome) -> AuthorityAck {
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

/// Revoke a device or the whole principal. A principal's own device may revoke another of its
/// devices or the principal; the org's identity authority revokes through its own service.
pub(crate) async fn revoke<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    caller: &Caller,
    submit: RevokeSubmit,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let principal = match &submit.target {
        RevocationTarget::Device { principal, .. } | RevocationTarget::Principal(principal) => {
            *principal
        }
        RevocationTarget::Secret { .. } | RevocationTarget::ExternalBinding { .. } => {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
    };
    if principal != caller.principal || shared.is_revoked(caller.principal, caller.device).await? {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let now = shared.now();
    let skew = if submit.requested_at > now {
        submit.requested_at.saturating_since(now)
    } else {
        now.saturating_since(submit.requested_at)
    };
    if skew.as_millis() > shared.limits.replay_window_ms {
        // A request time outside the window would let a stale retry append a second event.
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    let event = AuthorityEvent::Revocation {
        id: submit.id,
        target: submit.target.clone(),
        compromised_since: submit.compromised_since,
        at: submit.requested_at,
    };
    let scope = event.scope();
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let lease = scope_lease(shared, scope).await?;
    remember_credential(shared, scope, lease, &caller.credential).await?;
    let outcome = shared
        .journals
        .commit_authority(lease, &event, |_| Box::pin(async { Ok(()) }))
        .await?;
    // Committed and applied: now enforce. Its sessions end and its sends are denied until the
    // members' MLS Removes land; then every peer hears of it ahead of other traffic (§18.6).
    enforce(shared, sessions, &submit.target);
    if let Some(federation) = &shared.federation {
        federation.broadcast(&caller.credential, &event);
    }
    tracing::info!(%principal, "revocation committed and enforced");
    Ok(ack(&outcome))
}

/// The state key of the credential of the principal a scope's authority events are about
/// (which names its org).
fn credential_key() -> rtk_proto::DedupKey {
    crate::wire::state_key("credential", &[])
}

/// Keep the principal's credential with its scope before an event about it commits: a peer
/// takes a homed principal's revocation only with the credential showing its org (§18.6), and
/// a revocation's journal entry has no room for it, so it must already be stored when the entry
/// is applied, by the commit or by a replay after a crash.
async fn remember_credential<P, J>(
    shared: &Shared<P, J>,
    scope: Scope,
    lease: SequencerLease,
    credential: &rtk_proto::Signed<rtk_proto::PrincipalCredential>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, scope, Some(lease))
        .await?;
    tx.put(credential_key(), encode(credential)?).await?;
    tx.commit().await?;
    Ok(())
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
            shared
                .revoked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((*principal, Some(*device)));
            vec![*device]
        }
        RevocationTarget::Principal(principal) => {
            shared
                .revoked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((*principal, None));
            sessions.devices_of(*principal)
        }
        RevocationTarget::Secret { .. } | RevocationTarget::ExternalBinding { .. } => Vec::new(),
    };
    shared.hub.close_all(devices, &Outcome::PolicyDenied);
}

/// A peer's revocation (§18.6). The credential is the authenticated org context for principal,
/// external-binding, and secret events; the peer-side route check has already established that
/// the sender is pinned to speak for that org. Secret and external-binding revocations do not
/// close a local device session, but they must still be journaled so the custodian and key
/// binding consumers see them after replay.
pub(crate) async fn apply_foreign<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    credential: &rtk_proto::Signed<rtk_proto::PrincipalCredential>,
    event: AuthorityEvent,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let AuthorityEvent::Revocation { target, .. } = &event else {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    };
    let principal = match target {
        RevocationTarget::Device { principal, .. }
        | RevocationTarget::Principal(principal)
        | RevocationTarget::ExternalBinding { principal, .. } => Some(*principal),
        RevocationTarget::Secret { .. } => None,
    };
    let target = target.clone();
    // The credential shows whose principal it is, as of its issuance: a revocation only takes
    // authority away, so one of a principal whose credential has since expired still applies.
    let verified =
        crate::session::verify_credential(shared, credential, credential.statement.issued_at)?;
    if principal.is_some_and(|principal| verified.principal_id != principal) {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let scope = event.scope();
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let lease = scope_lease(shared, scope).await?;
    remember_credential(shared, scope, lease, credential).await?;
    shared
        .journals
        .commit_authority(lease, &event, |_| Box::pin(async { Ok(()) }))
        .await?;
    enforce(shared, sessions, &target);
    tracing::info!("a peer's revocation committed and enforced");
    Ok(())
}

/// Every revocation this broker holds (of its own principals, and those peers relayed to it),
/// including space-scoped secret revocations, except those of an org in `excluded`, with the
/// credential that authenticates the event's org. This is the replay source when a link comes
/// back after a partition.
pub(crate) async fn revocations_except<P, J>(
    shared: &Arc<Shared<P, J>>,
    excluded: &std::collections::BTreeSet<rtk_types::OrgId>,
) -> Vec<(
    rtk_proto::Signed<rtk_proto::PrincipalCredential>,
    AuthorityEvent,
)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut events = Vec::new();
    let Ok(scopes) = shared.journals.authority.scopes().await else {
        return events;
    };
    for scope in scopes {
        let Ok(Some(bytes)) = shared
            .journals
            .authority_state(scope, credential_key())
            .await
        else {
            continue;
        };
        let Ok(credential) = decode::<rtk_proto::Signed<rtk_proto::PrincipalCredential>>(&bytes)
        else {
            continue;
        };
        if excluded.contains(&credential.statement.org) {
            continue;
        }
        let mut position = 1;
        loop {
            let Ok(entries) = shared
                .journals
                .authority
                .read_from(scope, position, shared.limits.catch_up_page)
                .await
            else {
                break;
            };
            let Some(last) = entries.last().map(|entry| entry.position()) else {
                break;
            };
            for entry in entries {
                if let Ok(event @ AuthorityEvent::Revocation { .. }) =
                    AuthorityEvent::from_body(entry.body())
                {
                    events.push((credential.clone(), event));
                }
            }
            position = last + 1;
        }
    }
    events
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
    if submit.projection.principal != caller.principal {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    if submit.token.holder != caller.key.to_bytes()
        || submit.token.audience != format!("{:?}", shared.broker_id())
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let token = rtk_policy::CapabilityToken::from_bytes(submit.token.bytes.clone())
        .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
    token
        .revocation_ids(submit.token.root)
        .map_err(|_| BrokerError::refused(Outcome::PolicyDenied))?;
    if submit.projection.principal != caller.principal {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let event = AuthorityEvent::ConsentFilterChange {
        principal: caller.principal,
        version: submit.version,
        filter: encode(&crate::wire::ConsentFilterRecord {
            projection: submit.projection.clone(),
            token: submit.token.clone(),
        })?,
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
    let committed = shared
        .journals
        .commit_authority(lease, &event, |_| Box::pin(async { Ok(()) }))
        .await;
    let mut consent = shared.consent.lock().unwrap_or_else(|e| e.into_inner());
    let outcome = match committed {
        Ok(outcome) => outcome,
        Err(error) => {
            // The journal decides what is in force; the next read derives it again.
            consent.remove(&caller.principal);
            return Err(error);
        }
    };
    consent.insert(
        caller.principal,
        Some(Arc::new(crate::wire::ConsentFilterRecord {
            projection: submit.projection,
            token: submit.token,
        })),
    );
    Ok(ack(&outcome))
}

/// How often a principal's declared availability may change (§13.1).
const AVAILABILITY_CHANGE: DurationMs = DurationMs::from_millis(3_600_000);

/// A principal's stored card and when its availability last changed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredCard {
    pub(crate) card: rtk_proto::Signed<rtk_proto::Card>,
    pub(crate) availability_changed_at: Timestamp,
}

/// The principal's current visibility and stored card.
pub(crate) async fn principal_listing<P, J>(
    shared: &Shared<P, J>,
    principal: rtk_types::PrincipalId,
) -> BrokerResult<(Discoverability, Option<StoredCard>)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Principal(principal);
    let visibility = match shared
        .journals
        .authority_state(scope, visibility_key())
        .await?
    {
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

/// Store the principal's card record (not an authority event: its listing is).
async fn store_card<P, J>(
    shared: &Shared<P, J>,
    scope: Scope,
    lease: SequencerLease,
    record: Vec<u8>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, scope, Some(lease))
        .await?;
    tx.put(card_key(), record).await?;
    tx.commit().await?;
    Ok(())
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

/// Publish or update the caller's own card. A first publication (or one after unlisting) lists
/// the principal: not for a probationary identity (§13.3), within the card-creation rate per
/// identity and org, as a visibility change committed journal-first after the card is stored.
/// Every publication needs a higher version than the last (an identical resubmission is a
/// retry), and the declared availability may change at most once an hour, unlisting
/// notwithstanding; nothing on the card tracks whether the agent runs.
pub(crate) async fn publish_card<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    submit: CardPublish,
) -> BrokerResult<CardAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let card = submit.card;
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
    if shared.is_revoked(caller.principal, caller.device).await? {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let (visibility, stored) = principal_listing(shared, caller.principal).await?;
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
    let record = encode(&StoredCard {
        card: card.clone(),
        availability_changed_at,
    })?;
    let lease = scope_lease(shared, scope).await?;
    let position = if visibility == Discoverability::Listed {
        if !retry {
            store_card(shared, scope, lease, record).await?;
        }
        None
    } else {
        if caller.probationary {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if !retry
            && !shared.limiter.allow_identity(
                "card-creation",
                caller,
                shared.rates.card_creation,
                &shared.rates,
                now,
            )
        {
            return Err(BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(shared.rates.card_creation.per_ms),
            });
        }
        let event = AuthorityEvent::VisibilityChange {
            target: VisibilityTarget::Principal(caller.principal),
            visibility: Discoverability::Listed,
        };
        let key = visibility_event_key(&event, statement.version)?;
        if shared.journals.holds(scope, key).await? {
            // This version was listed and has since been unlisted: listing again takes a new
            // version.
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        // The card is stored first, so the listing finds it when its journal entry is applied,
        // by this commit or by a replay after a crash.
        if !retry {
            store_card(shared, scope, lease, record).await?;
        }
        let committed = shared
            .journals
            .commit_authority_keyed(lease, &event, key, |_| Box::pin(async { Ok(()) }))
            .await;
        match committed {
            Ok(outcome) => Some(ack(&outcome).position),
            Err(error) => {
                relist(shared, caller.principal).await;
                return Err(error);
            }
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
