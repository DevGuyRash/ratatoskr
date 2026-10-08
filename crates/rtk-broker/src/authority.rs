//! Principal-scoped authority events: revocations (§4.7) and broker-enforced consent filters
//! (§12.9). Space-scoped ones (policy generations, burns) run in the space's actor.
//!
//! Each scope's events are processed serially (INV-JNL-9) under the scope's lease, committed
//! journal-first, and only then acknowledged and enforced: a revocation ends the revoked
//! sessions after its append is durable and applied (ID-4.7-REVOKE), never before.

use std::sync::Arc;

use rtk_proto::{AuthorityEvent, RevocationTarget, Scope};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore, SequencerLease};
use rtk_types::Outcome;

use crate::context::{Caller, Shared};
use crate::error::{BrokerError, BrokerResult};
use crate::session::Sessions;
use crate::wire::{AuthorityAck, ConsentFilterSubmit, RevokeSubmit, encode};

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
    let outcome = shared
        .journals
        .commit_authority(lease, &event, |_| Box::pin(async { Ok(()) }))
        .await?;
    // Committed and applied: now enforce. Its sessions end and its sends are denied until the
    // members' MLS Removes land.
    let devices = match &submit.target {
        RevocationTarget::Device { device, .. } => {
            shared
                .revoked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((principal, Some(*device)));
            vec![*device]
        }
        _ => {
            shared
                .revoked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((principal, None));
            sessions.devices_of(principal)
        }
    };
    shared.hub.close_all(devices, &Outcome::PolicyDenied);
    tracing::info!(%principal, "revocation committed and enforced");
    Ok(ack(&outcome))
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
    shared
        .consent
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(caller.principal, Some(Arc::new(submit.projection)));
    Ok(ack(&outcome))
}
